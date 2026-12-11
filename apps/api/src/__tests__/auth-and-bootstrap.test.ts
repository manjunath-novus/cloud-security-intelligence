import cookieParser from "cookie-parser";
import express from "express";
import request from "supertest";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";

const {
  prismaMock,
  hashPasswordMock,
  verifyPasswordMock,
  createSessionMock,
  validateSessionMock,
  revokeSessionMock,
} = vi.hoisted(() => ({
  prismaMock: {
    user: {
      count: vi.fn(),
      create: vi.fn(),
      findUnique: vi.fn(),
    },
    organization: {
      create: vi.fn(),
    },
    organizationMembership: {
      create: vi.fn(),
    },
    session: {
      findUnique: vi.fn(),
    },
    $queryRaw: vi.fn(),
    $transaction: vi.fn(),
  },
  hashPasswordMock: vi.fn(),
  verifyPasswordMock: vi.fn(),
  createSessionMock: vi.fn(),
  validateSessionMock: vi.fn(),
  revokeSessionMock: vi.fn(),
}));

vi.mock("../db.js", () => ({
  prisma: prismaMock,
}));

vi.mock("../auth/password.js", () => ({
  hashPassword: hashPasswordMock,
  verifyPassword: verifyPasswordMock,
}));

vi.mock("../auth/session.js", () => ({
  createSession: createSessionMock,
  validateSession: validateSessionMock,
  revokeSession: revokeSessionMock,
}));

import authRouter from "../routes/auth.js";
import bootstrapRouter from "../routes/bootstrap.js";

const app = express();
app.use(express.json());
app.use(cookieParser());
app.use("/api/bootstrap", bootstrapRouter);
app.use("/api/auth", authRouter);

const VALID_SETUP_KEY = "s".repeat(32);
const VALID_TOKEN = "c".repeat(64);
const USER_ID = "11111111-1111-4111-8111-111111111111";
const ORG_ID = "22222222-2222-4222-8222-222222222222";

describe("Bootstrap & Authentication API", () => {
  const originalSetupKey = process.env.INITIAL_OWNER_SETUP_KEY;

  beforeEach(() => {
    vi.clearAllMocks();
    process.env.INITIAL_OWNER_SETUP_KEY = VALID_SETUP_KEY;

    hashPasswordMock.mockResolvedValue("hashed-password");
    verifyPasswordMock.mockResolvedValue(true);
    createSessionMock.mockResolvedValue({
      token: VALID_TOKEN,
      expiresAt: new Date(Date.now() + 3_600_000),
    });
    validateSessionMock.mockResolvedValue(null);
    revokeSessionMock.mockResolvedValue(undefined);

    prismaMock.$queryRaw.mockResolvedValue([]);
    prismaMock.user.count.mockResolvedValue(0);
    prismaMock.user.create.mockResolvedValue({
      id: USER_ID,
      email: "owner@acme.io",
    });
    prismaMock.organization.create.mockResolvedValue({
      id: ORG_ID,
      name: "Acme Security",
      slug: "acme-security-abcd1234",
    });
    prismaMock.organizationMembership.create.mockResolvedValue({});

    prismaMock.$transaction.mockImplementation(
      async (callback: (tx: typeof prismaMock) => Promise<unknown>) =>
        callback(prismaMock)
    );
  });

  afterEach(() => {
    process.env.INITIAL_OWNER_SETUP_KEY = originalSetupKey;
  });

  describe("POST /api/bootstrap/initial-owner", () => {
    it("should return 503 when INITIAL_OWNER_SETUP_KEY is not configured", async () => {
      delete process.env.INITIAL_OWNER_SETUP_KEY;

      const response = await request(app)
        .post("/api/bootstrap/initial-owner")
        .send({
          setupKey: VALID_SETUP_KEY,
          email: "owner@acme.io",
          password: "StrongPassword123!",
          organizationName: "Acme Security",
        })
        .expect(503);

      expect(response.body.error).toBe(
        "Initial owner setup is not configured."
      );
    });

    it("should return 403 when setupKey does not match", async () => {
      const response = await request(app)
        .post("/api/bootstrap/initial-owner")
        .send({
          setupKey: "x".repeat(32),
          email: "owner@acme.io",
          password: "StrongPassword123!",
          organizationName: "Acme Security",
        })
        .expect(403);

      expect(response.body.error).toBe("Invalid setup key.");
    });

    it("should return 409 when an initial owner already exists", async () => {
      prismaMock.user.count.mockResolvedValue(1);

      const response = await request(app)
        .post("/api/bootstrap/initial-owner")
        .send({
          setupKey: VALID_SETUP_KEY,
          email: "owner@acme.io",
          password: "StrongPassword123!",
          organizationName: "Acme Security",
        })
        .expect(409);

      expect(response.body.error).toBe(
        "Initial owner setup has already been completed."
      );
      expect(prismaMock.user.create).not.toHaveBeenCalled();
    });

    it("should create initial owner, organization, OWNER membership, and session cookie", async () => {
      const response = await request(app)
        .post("/api/bootstrap/initial-owner")
        .send({
          setupKey: VALID_SETUP_KEY,
          email: "Owner@Acme.io",
          password: "StrongPassword123!",
          organizationName: "Acme Security",
        })
        .expect(201);

      expect(response.body).toMatchObject({
        message: "Initial owner created successfully.",
        user: {
          id: USER_ID,
          email: "owner@acme.io",
        },
        organization: {
          id: ORG_ID,
          name: "Acme Security",
        },
      });

      expect(prismaMock.organizationMembership.create).toHaveBeenCalledWith({
        data: {
          userId: USER_ID,
          organizationId: ORG_ID,
          role: "OWNER",
        },
      });

      const cookies = response.headers["set-cookie"];
      expect(cookies).toBeDefined();
      expect(cookies[0]).toContain(`session=${VALID_TOKEN}`);
      expect(cookies[0]).toContain("HttpOnly");
    });
  });

  describe("/api/auth endpoints", () => {
    it("should block public registration with 403", async () => {
      const response = await request(app)
        .post("/api/auth/register")
        .send({
          email: "newuser@acme.io",
          password: "StrongPassword123!",
        })
        .expect(403);

      expect(response.body.error).toBe("Registration is not available yet.");
    });

    it("should reject login with invalid credentials or suspended user", async () => {
      prismaMock.user.findUnique.mockResolvedValue({
        id: USER_ID,
        email: "owner@acme.io",
        passwordHash: "hashed-password",
        status: "ACTIVE",
      });
      verifyPasswordMock.mockResolvedValueOnce(false);

      await request(app)
        .post("/api/auth/login")
        .send({
          email: "owner@acme.io",
          password: "WrongPassword123!",
        })
        .expect(401);

      prismaMock.user.findUnique.mockResolvedValueOnce({
        id: USER_ID,
        email: "owner@acme.io",
        passwordHash: "hashed-password",
        status: "SUSPENDED",
      });

      await request(app)
        .post("/api/auth/login")
        .send({
          email: "owner@acme.io",
          password: "StrongPassword123!",
        })
        .expect(401);
    });

    it("should authenticate active user on login and return user on GET /me", async () => {
      prismaMock.user.findUnique.mockResolvedValue({
        id: USER_ID,
        email: "owner@acme.io",
        passwordHash: "hashed-password",
        status: "ACTIVE",
      });

      const loginResponse = await request(app)
        .post("/api/auth/login")
        .send({
          email: "owner@acme.io",
          password: "StrongPassword123!",
        })
        .expect(200);

      expect(loginResponse.body.user).toEqual({
        id: USER_ID,
        email: "owner@acme.io",
      });

      validateSessionMock.mockResolvedValueOnce({
        userId: USER_ID,
        email: "owner@acme.io",
      });

      const meResponse = await request(app)
        .get("/api/auth/me")
        .set("Cookie", `session=${VALID_TOKEN}`)
        .expect(200);

      expect(meResponse.body.user).toEqual({
        id: USER_ID,
        email: "owner@acme.io",
      });
    });

    it("should reject unauthenticated GET /me with 401 and revoke session on POST /logout", async () => {
      await request(app).get("/api/auth/me").expect(401);

      await request(app)
        .post("/api/auth/logout")
        .set("Cookie", `session=${VALID_TOKEN}`)
        .expect(200);

      expect(revokeSessionMock).toHaveBeenCalledWith(VALID_TOKEN);
    });
  });
});