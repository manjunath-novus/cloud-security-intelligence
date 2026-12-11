import cookieParser from "cookie-parser";
import express from "express";
import request from "supertest";
import { beforeEach, describe, expect, it, vi } from "vitest";

const VALID_TOKEN = "d".repeat(64);
const USER_ID = "11111111-1111-4111-8111-111111111111";
const ORG_A_ID = "22222222-2222-4222-8222-222222222222";
const ORG_B_ID = "33333333-3333-4333-8333-333333333333";

const { prismaMock, validateSessionMock } = vi.hoisted(() => ({
  prismaMock: {
    organizationMembership: {
      findUnique: vi.fn(),
    },
    cloudAccount: {
      findMany: vi.fn(),
      findFirst: vi.fn(),
      create: vi.fn(),
      updateMany: vi.fn(),
    },
  },
  validateSessionMock: vi.fn(),
}));

vi.mock("../db.js", () => ({
  prisma: prismaMock,
}));

vi.mock("../auth/session.js", () => ({
  validateSession: validateSessionMock,
}));

import cloudAccountsRouter from "../routes/cloudAccounts.js";

const app = express();
app.use(express.json());
app.use(cookieParser());
app.use("/api/cloud-accounts", cloudAccountsRouter);

function authAs(
  role: "OWNER" | "ADMIN" | "SECURITY_ANALYST" | "VIEWER",
  organizationId = ORG_A_ID
) {
  validateSessionMock.mockResolvedValue({
    userId: USER_ID,
    email: "analyst@acme.io",
  });

  prismaMock.organizationMembership.findUnique.mockResolvedValue({
    userId: USER_ID,
    organizationId,
    role,
    organization: {
      id: organizationId,
      status: "ACTIVE",
    },
  });

  return {
    Cookie: `session=${VALID_TOKEN}`,
    "X-Organization-Id": organizationId,
  };
}

describe("Cloud Accounts Multi-Tenant Isolation & RBAC API", () => {
  beforeEach(() => {
    vi.clearAllMocks();
    validateSessionMock.mockResolvedValue(null);
    prismaMock.organizationMembership.findUnique.mockResolvedValue(null);
    prismaMock.cloudAccount.findMany.mockResolvedValue([]);
    prismaMock.cloudAccount.findFirst.mockResolvedValue(null);
    prismaMock.cloudAccount.create.mockResolvedValue({});
    prismaMock.cloudAccount.updateMany.mockResolvedValue({ count: 1 });
  });

  it("should reject unauthenticated requests with 401", async () => {
    await request(app).get("/api/cloud-accounts").expect(401);
  });

  it("should reject requests when user is not a member of the target organization", async () => {
    validateSessionMock.mockResolvedValue({
      userId: USER_ID,
      email: "analyst@acme.io",
    });
    prismaMock.organizationMembership.findUnique.mockResolvedValue(null);

    await request(app)
      .get("/api/cloud-accounts")
      .set("Cookie", `session=${VALID_TOKEN}`)
      .set("X-Organization-Id", ORG_B_ID)
      .expect(403);
  });

  it("should scope GET /api/cloud-accounts strictly to the active organization", async () => {
    const orgAAccounts = [
      {
        id: "aaaa1111-1111-4111-8111-111111111111",
        organizationId: ORG_A_ID,
        name: "Acme Azure Prod",
        provider: "AZURE",
        accountId: "sub-acme-01",
        isActive: true,
      },
    ];
    prismaMock.cloudAccount.findMany.mockResolvedValue(orgAAccounts);

    const response = await request(app)
      .get("/api/cloud-accounts")
      .set(authAs("VIEWER", ORG_A_ID))
      .expect(200);

    expect(response.body.count).toBe(1);
    expect(response.body.accounts).toEqual(orgAAccounts);
    expect(prismaMock.cloudAccount.findMany).toHaveBeenCalledWith({
      where: { organizationId: ORG_A_ID },
      orderBy: { createdAt: "desc" },
    });
  });

  it("should return 404 when requesting a cloud account belonging to another organization", async () => {
    prismaMock.cloudAccount.findFirst.mockResolvedValue(null);

    const response = await request(app)
      .get("/api/cloud-accounts/bbbb2222-2222-4222-8222-222222222222")
      .set(authAs("ADMIN", ORG_A_ID))
      .expect(404);

    expect(response.body.error).toBe("Cloud account not found.");
    expect(prismaMock.cloudAccount.findFirst).toHaveBeenCalledWith({
      where: {
        id: "bbbb2222-2222-4222-8222-222222222222",
        organizationId: ORG_A_ID,
      },
    });
  });

  it("should forbid SECURITY_ANALYST and VIEWER from registering, activating, or deactivating cloud accounts", async () => {
    await request(app)
      .post("/api/cloud-accounts")
      .set(authAs("SECURITY_ANALYST", ORG_A_ID))
      .send({
        name: "Unauthorized Account",
        provider: "AZURE",
        accountId: "sub-unauth-01",
      })
      .expect(403);

    await request(app)
      .patch("/api/cloud-accounts/aaaa1111-1111-4111-8111-111111111111/deactivate")
      .set(authAs("VIEWER", ORG_A_ID))
      .expect(403);

    expect(prismaMock.cloudAccount.create).not.toHaveBeenCalled();
    expect(prismaMock.cloudAccount.updateMany).not.toHaveBeenCalled();
  });

  it("should allow ADMIN to register and toggle cloud account activation within their organization", async () => {
    const createdAccount = {
      id: "aaaa1111-1111-4111-8111-111111111111",
      organizationId: ORG_A_ID,
      name: "Acme Azure Prod",
      provider: "AZURE",
      accountId: "sub-acme-01",
      environment: "production",
      isActive: true,
    };

    prismaMock.cloudAccount.findFirst.mockResolvedValueOnce(null);
    prismaMock.cloudAccount.create.mockResolvedValueOnce(createdAccount);

    const createRes = await request(app)
      .post("/api/cloud-accounts")
      .set(authAs("ADMIN", ORG_A_ID))
      .send({
        name: "Acme Azure Prod",
        provider: "AZURE",
        accountId: "sub-acme-01",
        environment: "production",
      })
      .expect(201);

    expect(createRes.body.account).toEqual(createdAccount);

    prismaMock.cloudAccount.findFirst.mockResolvedValueOnce(createdAccount);

    const deactivateRes = await request(app)
      .patch(`/api/cloud-accounts/${createdAccount.id}/deactivate`)
      .set(authAs("ADMIN", ORG_A_ID))
      .expect(200);

    expect(deactivateRes.body.account.isActive).toBe(false);
  });
});