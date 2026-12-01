import type { CookieOptions, Request, Response } from "express";
import { db } from "../db/db.js";
import { emailVerificationTokens, oauthAccounts, passwordResetTokens, sessions, users } from "../models/auth.schema.js";
import * as bcrypt from "bcryptjs";
import { and, eq, gt, isNull, sql } from "drizzle-orm";
import crypto from 'crypto'
import { sendVerificationLink } from "../services/emailsend.service.js";
import { clearAuthCookies, createSession, generateAuthTokens, hashToken, REFRESH_TOKEN_TTL_MS, setAuthCookies } from "../services/token.service.js";
import { createGoogleAuthRequest, getGoogleProfile } from "../services/google.service.js";
import { permission, userPermissions } from "../models/company.schema.js";

type Permission = (typeof permission.enumValues)[number];
const isPermission = (p: unknown): p is Permission =>
  typeof p === "string" && (permission.enumValues as readonly string[]).includes(p);

const UUID_RE = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i;

const oauthCookie: CookieOptions = {
  httpOnly: true,
  secure: process.env.NODE_ENV === "production",
  sameSite: "lax",                  // must be lax: the callback is a cross-site redirect from google.com
  path: "/api/auth/google",         // only sent to the Google routes
  maxAge: 10 * 60 * 1000,           // 10 minutes to complete the login
};

async function hashPassword(plainTextPassword: string): Promise<string> {
  const saltRounds = 10;
  const hashedPassword = await bcrypt.hash(plainTextPassword, saltRounds);
  return hashedPassword;
}

const EMAIL_RE = /^[^\s@]+@[^\s@]+\.[^\s@]+$/;

const UserController = {
  signup: async (req: Request, res: Response) => {
    try {
      const { email, password, name } = req.body ?? {};

      if (
        typeof email !== "string" ||
        typeof password !== "string" ||
        typeof name !== "string" ||
        !name.trim()
      ) {
        return res
          .status(400)
          .json({ message: "name, email and password are required" });
      }

      const normalizedEmail = email.trim().toLowerCase();
      if (!EMAIL_RE.test(normalizedEmail)) {
        return res.status(400).json({ message: "Invalid email address" });
      }
      if (password.length < 8) {
        return res
          .status(400)
          .json({ message: "Password must be at least 8 characters" });
      }

      const passwordHash = await hashPassword(password);

      const [user] = await db
        .insert(users)
        .values({ name: name.trim(), email: normalizedEmail, passwordHash })
        .returning({
          id: users.id,
          name: users.name,
          email: users.email,
          isEmailVerified: users.isEmailVerified,
          createdAt: users.createdAt,
        });

      if (user) {
        await sendVerificationLink(user, "VERIFY_EMAIL");
      }

      return res.status(201).json({ message: "User created", user });
    } catch (error: any) {
      // 23505 = unique_violation (email already exists)
      const code = error?.code ?? error?.cause?.code;
      if (code === "23505") {
        return res.status(409).json({ message: "Email already registered" });
      }
      console.error("Signup error:", error);
      return res.status(500).json({ message: "Internal server error" });
    }
  },

  resendVerificationEmail: async (req: Request, res: Response) => {

    const genericResponse = {
      message: "If that account exists and isn't verified yet, a new link has been sent",
    };

    try {
      const { email } = req.body ?? {};
      if (typeof email !== 'string' || !email.trim()) {
        return res.status(400).json({ status_code: 400, message: "Email is required" })
      }

      const normalizedEmail = email.trim().toLowerCase();
      const [user] = await db.select({
        id: users.id,
        name: users.name,
        email: users.email,
        isEmailVerified: users.isEmailVerified
      }).from(users).where(eq(users.email, normalizedEmail)).limit(1)

      // Reply first, so response time doesn't reveal whether the account exists
      res.status(200).json(genericResponse);
      if (!user || user.isEmailVerified) return;

      await db.update(emailVerificationTokens)
        .set({ usedAt: new Date() }).where(and(eq(emailVerificationTokens.userId, user.id), isNull(emailVerificationTokens.usedAt)))

      await sendVerificationLink(user, "VERIFY_EMAIL");
    } catch (error) {
      console.error("Resend verification error:", error);
      if (!res.headersSent) res.status(500).json({ message: "Internal server error" });
    }
  },

  login: async (req: Request, res: Response) => {
    try {
      const { email, password } = req.body ?? {};

      if (typeof email !== "string" || !email.trim()) {
        return res
          .status(400)
          .json({ status_code: 400, message: "Email is required" });
      }
      if (typeof password !== "string" || !password) {
        return res
          .status(400)
          .json({ status_code: 400, message: "Password is required" });
      }

      const normalizedEmail = email.trim().toLowerCase();

      const [user] = await db
        .select()
        .from(users)
        .where(eq(users.email, normalizedEmail))
        .limit(1);

      const isMatch =
        !!user?.passwordHash &&
        (await bcrypt.compare(password, user.passwordHash));

      if (!user || !isMatch) {
        return res
          .status(401)
          .json({ status_code: 401, message: "Invalid email or password" });
      }

      if (!user.isEmailVerified) {
        return res
          .status(400)
          .json({ status_code: 400, message: "Please authenticate your email" });
      }
      await createSession(res, user)
      const { passwordHash: _, ...safeUser } = user;
      return res
        .status(200)
        .json({
          status_code: 200,
          message: "Login successful",
          user: safeUser,
        });
    } catch (error) {
      console.error("Login error:", error);
      return res
        .status(500)
        .json({ status_code: 500, message: "Internal server error" });
    }
  },

  googleStart: async (req: Request, res: Response) => {
    try {
      const { url, state, codeVerifier } = await createGoogleAuthRequest();
      res.cookie("oauth_state", state, oauthCookie);
      res.cookie("oauth_code_verifier", codeVerifier, oauthCookie);
      return res.redirect(url);
    } catch (error) {
      console.error("Google start error:", error);
      return res.status(500).json({ status_code: 500, message: "Internal server error" });
    }
  },

  googleCallback: async (req: Request, res: Response) => {
    // Single-use: clear the temporary cookies whatever happens
    const expectedState = req.cookies?.oauth_state;
    const codeVerifier = req.cookies?.oauth_code_verifier;
    res.clearCookie("oauth_state", { ...oauthCookie, maxAge: undefined });
    res.clearCookie("oauth_code_verifier", { ...oauthCookie, maxAge: undefined });

    try {
      const { code, state, error } = req.query;

      // User clicked "Cancel" on Google's screen
      if (error) {
        return res.status(400).json({ status_code: 400, message: "Google login was cancelled" });
      }

      if (
        typeof code !== "string" ||
        typeof state !== "string" ||
        typeof expectedState !== "string" ||
        typeof codeVerifier !== "string" ||
        state !== expectedState
      ) {
        return res.status(400).json({ status_code: 400, message: "Invalid OAuth state" });
      }

      const profile = await getGoogleProfile(code, codeVerifier);

      const user = await db.transaction(async (tx) => {
        // Case A: returning Google user
        const [linked] = await tx
          .select({ id: users.id, email: users.email })
          .from(oauthAccounts)
          .innerJoin(users, eq(oauthAccounts.userId, users.id))
          .where(
            and(
              eq(oauthAccounts.provider, "google"),
              eq(oauthAccounts.providerAccountId, profile.sub),
            ),
          )
          .limit(1);

        if (linked) return linked;

        // Cases B and C both trust the email, so Google must have verified it
        if (!profile.emailVerified) return null;

        const [existing] = await tx
          .select()
          .from(users)
          .where(eq(users.email, profile.email))
          .limit(1);

        let account: { id: string; email: string };

        if (existing) {
          // Case B: link to the existing account
          await tx
            .update(users)
            .set({
              isEmailVerified: true,
              // Pre-account-takeover protection: an unverified account's password
              // may have been set by someone else.
              ...(existing.isEmailVerified ? {} : { passwordHash: null }),
            })
            .where(eq(users.id, existing.id));
          account = { id: existing.id, email: existing.email };
        } else {
          // Case C: brand-new user
          const [created] = await tx
            .insert(users)
            .values({
              name: profile.name,
              email: profile.email,
              passwordHash: null,
              isEmailVerified: true,
            })
            .returning({ id: users.id, email: users.email });
          account = created!;
        }

        await tx.insert(oauthAccounts).values({
          userId: account.id,
          provider: "google",
          providerAccountId: profile.sub,
        });

        return account;
      });

      if (!user) {
        return res.status(400).json({ status_code: 400, message: "Your Google email is not verified" });
      }

      await createSession(res, user);

      // No frontend yet: land on /me to see the result. Later: res.redirect(process.env.FRONTEND_URL!)
      return res.redirect("/api/me");
    } catch (error) {
      console.error("Google callback error:", error);
      return res.status(500).json({ status_code: 500, message: "Google login failed" });
    }
  },



  verifyEmail: async (req: Request, res: Response) => {
    try {
      // Email links are GET requests (?token=...), but also accept a JSON body
      const token = req.query.token ?? req.body?.token;

      if (!token || typeof token !== "string") {
        return res.status(400).json({
          message: "Verification token is required",
        });
      }

      const tokenHash = crypto.createHash("sha256").update(token).digest("hex");

      const verifiedUserId = await db.transaction(async (tx) => {
        // Atomically claim the token: only succeeds if it exists, is unused and
        // not expired. Prevents the same link being used twice concurrently.
        const [claimed] = await tx
          .update(emailVerificationTokens)
          .set({ usedAt: new Date() })
          .where(
            and(
              eq(emailVerificationTokens.tokenHash, tokenHash),
              isNull(emailVerificationTokens.usedAt),
              gt(emailVerificationTokens.expiresAt, new Date()),
            ),
          )
          .returning({ userId: emailVerificationTokens.userId });

        if (!claimed) return null;

        await tx
          .update(users)
          .set({ isEmailVerified: true })
          .where(eq(users.id, claimed.userId));

        return claimed.userId;
      });

      if (!verifiedUserId) {
        return res.status(400).json({
          message: "Verification link is invalid or has expired",
        });
      }

      return res.status(200).json({ message: "Email verified successfully" });
    } catch (error) {
      console.error("Verify email error:", error);
      return res.status(500).json({ message: "Internal server error" });
    }
  },

  refresh: async (req: Request, res: Response) => {
    try {
      const refreshToken = req.cookies?.refreshToken;
      if (typeof refreshToken !== "string" || !refreshToken) {
        return res.status(400).json({ status_code: 400, message: "Refresh token is required" });
      }

      const tokens = await db.transaction(async (tx) => {
        // Atomically revoke the presented token. Only succeeds if it exists,
        // isn't revoked and isn't expired, so the same token can't be used twice.
        const [session] = await tx
          .update(sessions)
          .set({ revokedAt: new Date() })
          .where(
            and(
              eq(sessions.refreshTokenHash, hashToken(refreshToken)),
              isNull(sessions.revokedAt),
              gt(sessions.expiresAt, new Date()),
            ),
          )
          .returning({ userId: sessions.userId });

        if (!session) return null;

        const [user] = await tx
          .select({ id: users.id, email: users.email })
          .from(users)
          .where(eq(users.id, session.userId))
          .limit(1);

        if (!user) return null;

        const newTokens = generateAuthTokens({ userId: user.id, email: user.email });

        await tx.insert(sessions).values({
          userId: user.id,
          refreshTokenHash: hashToken(newTokens.refreshToken),
          expiresAt: new Date(Date.now() + REFRESH_TOKEN_TTL_MS),
        });

        return newTokens;
      });

      if (!tokens) {
        clearAuthCookies(res);
        return res.status(401).json({ status_code: 401, message: "Invalid or expired refresh token" });
      }
      setAuthCookies(res, tokens);

      return res.status(200).json({ status_code: 200, message: "Token refreshed" });
    } catch (error) {
      console.error("Refresh error:", error);
      return res.status(500).json({ status_code: 500, message: "Internal server error" });
    }
  },

  logout: async (req: Request, res: Response) => {
    try {
      const refreshToken = req.cookies?.refreshToken;

      if (typeof refreshToken === "string" && refreshToken) {
        await db
          .update(sessions)
          .set({ revokedAt: new Date() })
          .where(
            and(
              eq(sessions.refreshTokenHash, hashToken(refreshToken)),
              isNull(sessions.revokedAt),
            ),
          );
      }

      clearAuthCookies(res);
      return res.status(200).json({ status_code: 200, message: "Logged out successfully" });
    } catch (error) {
      console.error("Logout error:", error);
      return res.status(500).json({ status_code: 500, message: "Internal server error" });

    }
  },

  me: async (req: Request, res: Response) => {
    try {
      const userId = req.user?.userId;
      if (!userId) {
        return res.status(401).json({ status_code: 401, message: "Unauthorized" });
      }

      const [user] = await db
        .select({
          id: users.id,
          name: users.name,
          email: users.email,
          isEmailVerified: users.isEmailVerified,
          createdAt: users.createdAt,
        })
        .from(users)
        .where(eq(users.id, userId))
        .limit(1);

      if (!user) {
        return res.status(404).json({ status_code: 404, message: "User not found" });
      }

      return res.status(200).json({ status_code: 200, user });
    } catch (error) {
      console.error("Me error:", error);
      return res.status(500).json({ status_code: 500, message: "Internal server error" });
    }
  },

  forgotPassword: async (req: Request, res: Response) => {
    try {
      const { email } = req.body ?? {}

      if (typeof email !== 'string' || !email.trim()) {
        return res.status(400).json({ status_code: 400, message: "Email is required" })
      }

      const normalizedEmail = email.trim().toLowerCase();
      if (!EMAIL_RE.test(normalizedEmail)) {
        return res.status(400).json({ message: "Invalid email address" });
      }

      const [user] = await db.select({
        id: users.id,
        name: users.name,
        email: users.email,
        isEmailVerified: users.isEmailVerified
      }).from(users).where(eq(users.email, normalizedEmail)).limit(1)

      res.status(200).json({ message: "If that account exists, a reset link has been sent" });

      if (!user?.isEmailVerified) return;

      await db.update(passwordResetTokens)
        .set({ usedAt: new Date() })
        .where(and(eq(passwordResetTokens.userId, user.id), isNull(passwordResetTokens.usedAt)));

      await sendVerificationLink(user, "FORGOT_PASSWORD");

    } catch (error) {
      console.error("Forgot password error:", error);
      if (!res.headersSent) res.status(500).json({ message: "Internal server error" });
    }
  },

  resetPassword: async (req: Request, res: Response) => {
    try {
      const { newPassword } = req.body ?? {};
      // Prefer the body: query strings end up in server and proxy logs
      const token = req.body?.token ?? req.query.token;

      if (!token || typeof token !== "string") {
        return res.status(400).json({ status_code: 400, message: "Reset token is required" });
      }
      if (typeof newPassword !== "string" || newPassword.length < 8) {
        return res.status(400).json({ status_code: 400, message: "Password must be at least 8 characters" });
      }
      // bcrypt ignores everything after 72 bytes (bytes, not characters)
      if (bcrypt.truncates(newPassword)) {
        return res.status(400).json({ status_code: 400, message: "Password must be at most 72 bytes" });
      }

      // bcrypt is slow on purpose, so do it before the transaction takes any locks
      const passwordHash = await hashPassword(newPassword);

      const wasReset = await db.transaction(async (tx) => {
        // 1. Claim the token, same pattern as verifyEmail
        const [claimed] = await tx
          .update(passwordResetTokens)
          .set({ usedAt: new Date() })
          .where(
            and(
              eq(passwordResetTokens.tokenHash, hashToken(token)),
              isNull(passwordResetTokens.usedAt),
              gt(passwordResetTokens.expiresAt, new Date()),
            ),
          )
          .returning({ userId: passwordResetTokens.userId });

        if (!claimed) return false;

        // 2. Change the password
        await tx.update(users).set({ passwordHash }).where(eq(users.id, claimed.userId));

        // 3. Cancel any other reset links for this user
        await tx
          .update(passwordResetTokens)
          .set({ usedAt: new Date() })
          .where(and(eq(passwordResetTokens.userId, claimed.userId), isNull(passwordResetTokens.usedAt)));

        // 4. Log out every device. The lock waits for refreshes that are mid-way, otherwise
        // the session they are inserting would survive the revoke. Released on commit.
        await tx.execute(sql`LOCK TABLE ${sessions} IN SHARE ROW EXCLUSIVE MODE`);
        await tx
          .update(sessions)
          .set({ revokedAt: new Date() })
          .where(and(eq(sessions.userId, claimed.userId), isNull(sessions.revokedAt)));

        return true;
      });

      if (!wasReset) {
        return res.status(400).json({ status_code: 400, message: "Reset link is invalid or has expired" });
      }

      clearAuthCookies(res);
      return res.status(200).json({ status_code: 200, message: "Password reset successfully. Please log in again." });
    } catch (error) {
      console.error("Reset password error:", error);
      return res.status(500).json({ status_code: 500, message: "Internal server error" });
    }
  },

  // Admin-only: replaces the target user's permission set with exactly `permissions`.
  // An empty array revokes everything.
  modifyPermissions: async (req: Request, res: Response) => {
    try {
      const adminId = req.user?.userId;
      if (!adminId) return res.status(401).json({ status_code: 401, message: "Unauthorized" });

      const { userId, permissions } = req.body ?? {};

      if (typeof userId !== "string" || !UUID_RE.test(userId)) {
        return res.status(400).json({ status_code: 400, message: "Valid user id is required" });
      }
      if (!Array.isArray(permissions) || !permissions.every(isPermission)) {
        return res.status(400).json({ status_code: 400, message: "Invalid permissions" });
      }

      const [admin] = await db
        .select({ role: users.role, companyId: users.companyId })
        .from(users)
        .where(eq(users.id, adminId))
        .limit(1);
      if (!admin || admin.role !== "admin" || !admin.companyId) {
        return res.status(403).json({ status_code: 403, message: "Only admins can modify permissions" });
      }

      // Target must be in the admin's own company; 404 either way so we don't leak other companies' users.
      const [target] = await db
        .select({ id: users.id, role: users.role })
        .from(users)
        .where(and(eq(users.id, userId), eq(users.companyId, admin.companyId)))
        .limit(1);
      if (!target) {
        return res.status(404).json({ status_code: 404, message: "User not found" });
      }
      if (target.role === "admin" && target.id !== adminId) {
        return res.status(403).json({ status_code: 403, message: "Admins cannot modify other admins' permissions" });
      }

      const unique = [...new Set(permissions)];

      await db.transaction(async (tx) => {
        await tx.delete(userPermissions).where(eq(userPermissions.userId, target.id));
        if (unique.length > 0) {
          await tx.insert(userPermissions).values(
            unique.map((p) => ({ userId: target.id, permission: p, grantedBy: adminId })),
          );
        }
      });

      return res.status(200).json({
        status_code: 200,
        message: "Permissions updated",
        permissions: unique,
      });
    } catch (error) {
      console.error("Modify permissions error:", error);
      return res.status(500).json({ status_code: 500, message: "Internal server error" });
    }
  },
};

export default UserController;
