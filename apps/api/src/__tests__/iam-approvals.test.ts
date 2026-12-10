import cookieParser from "cookie-parser";
import express from "express";
import request from "supertest";
import { beforeEach, describe, expect, it, vi } from "vitest";

const VALID_TOKEN = "b".repeat(64);
const REQUESTER_ID = "11111111-1111-4111-8111-111111111111";
const REQUESTER_EMAIL = "analyst@example.com";
const ADMIN_ID = "99999999-9999-4999-8999-999999999999";
const ADMIN_EMAIL = "admin@example.com";
const ORG_ID = "22222222-2222-4222-8222-222222222222";

const { prismaMock } = vi.hoisted(() => ({
  prismaMock: {
    session: {
      findUnique: vi.fn(),
    },
    organizationMembership: {
      findUnique: vi.fn(),
    },
    cloudAccount: {
      findUnique: vi.fn(),
      findFirst: vi.fn(),
    },
    cloudIdentity: {
      findFirst: vi.fn(),
    },
    iamRemediationApproval: {
      create: vi.fn(),
      findMany: vi.fn(),
      findUnique: vi.fn(),
      findFirst: vi.fn(),
      updateMany: vi.fn(),
    },
    iamRemediationVerification: {
      create: vi.fn(),
      findMany: vi.fn(),
      findUnique: vi.fn(),
      findFirst: vi.fn(),
      updateMany: vi.fn(),
    },
    $transaction: vi.fn(),
  },
}));

vi.mock("../db.js", () => ({
  prisma: prismaMock,
}));

import iamRouter from "../routes/iam.js";

const app = express();
app.use(express.json());
app.use(cookieParser());
app.use("/api/iam", iamRouter);

function authAs(
  role: "OWNER" | "ADMIN" | "SECURITY_ANALYST" | "VIEWER" = "SECURITY_ANALYST",
  user = { id: REQUESTER_ID, email: REQUESTER_EMAIL }
) {
  prismaMock.session.findUnique.mockResolvedValue({
    id: "session-1",
    userId: user.id,
    revokedAt: null,
    expiresAt: new Date(Date.now() + 60_000),
    user: {
      id: user.id,
      email: user.email,
      status: "ACTIVE",
    },
  });

  prismaMock.organizationMembership.findUnique.mockResolvedValue({
    userId: user.id,
    organizationId: ORG_ID,
    role,
    organization: {
      id: ORG_ID,
      status: "ACTIVE",
    },
  });

  return {
    Cookie: `session=${VALID_TOKEN}`,
    "X-Organization-Id": ORG_ID,
  };
}

describe("IAM Remediation Approval API", () => {
  beforeEach(() => {
    vi.clearAllMocks();

    authAs("SECURITY_ANALYST");

    prismaMock.cloudAccount.findFirst.mockResolvedValue({
      id: "11111111-1111-4111-8111-111111111111",
      name: "Prod Account",
    });

    prismaMock.cloudIdentity.findFirst.mockResolvedValue({
      id: "22222222-2222-4222-8222-222222222222",
    });

    prismaMock.iamRemediationApproval.create.mockResolvedValue({});
    prismaMock.iamRemediationApproval.findMany.mockResolvedValue([]);
    prismaMock.iamRemediationApproval.findUnique.mockResolvedValue(null);
    prismaMock.iamRemediationApproval.findFirst.mockResolvedValue(null);
    prismaMock.iamRemediationApproval.updateMany.mockResolvedValue({
      count: 1,
    });

    prismaMock.iamRemediationVerification.findFirst.mockResolvedValue(null);
    prismaMock.iamRemediationVerification.findUnique.mockResolvedValue(null);

    prismaMock.$transaction.mockImplementation(
      async (callback: (transaction: typeof prismaMock) => Promise<unknown>) =>
        callback(prismaMock),
    );
  });

  it("should reject unauthenticated requests with 401", async () => {
    await request(app)
      .get("/api/iam/approvals")
      .query({ cloudAccountId: "11111111-1111-4111-8111-111111111111" })
      .expect(401);
  });

  it("should reject requests missing X-Organization-Id with 400", async () => {
    await request(app)
      .get("/api/iam/approvals")
      .set("Cookie", `session=${VALID_TOKEN}`)
      .query({ cloudAccountId: "11111111-1111-4111-8111-111111111111" })
      .expect(400);
  });

  it("should forbid VIEWER role from creating remediation approval requests", async () => {
    await request(app)
      .post("/api/iam/approvals")
      .set(authAs("VIEWER"))
      .send({
        cloudAccountId: "11111111-1111-4111-8111-111111111111",
        cloudIdentityId: "22222222-2222-4222-8222-222222222222",
        ruleId: "IAM-AZ-001",
        recommendationTitle: "Remove excessive permissions",
        requestReason: "Requesting approval to reduce excessive IAM permissions.",
      })
      .expect(403);

    expect(prismaMock.iamRemediationApproval.create).not.toHaveBeenCalled();
  });

  it("should forbid SECURITY_ANALYST role from making approval decisions", async () => {
    const approvalId = "33333333-3333-4333-8333-333333333333";

    await request(app)
      .patch(`/api/iam/approvals/${approvalId}/decision`)
      .set(authAs("SECURITY_ANALYST"))
      .send({
        action: "APPROVE",
        reviewComment: "Analyst trying to approve.",
      })
      .expect(403);

    expect(prismaMock.iamRemediationApproval.updateMany).not.toHaveBeenCalled();
  });

  it("should create a remediation approval request bound to the authenticated user", async () => {
    const approval = {
      id: "33333333-3333-4333-8333-333333333333",
      cloudAccountId: "11111111-1111-4111-8111-111111111111",
      cloudIdentityId: "22222222-2222-4222-8222-222222222222",
      ruleId: "IAM-AZ-001",
      recommendationTitle: "Remove excessive permissions",
      requestedBy: REQUESTER_EMAIL,
      requestedByUserId: REQUESTER_ID,
      requestReason: "Requesting approval to reduce excessive IAM permissions.",
      status: "PENDING",
    };

    prismaMock.iamRemediationApproval.create.mockResolvedValue(approval);

    const response = await request(app)
      .post("/api/iam/approvals")
      .set(authAs("SECURITY_ANALYST"))
      .send({
        cloudAccountId: approval.cloudAccountId,
        cloudIdentityId: approval.cloudIdentityId,
        ruleId: approval.ruleId,
        recommendationTitle: approval.recommendationTitle,
        requestReason: approval.requestReason,
      })
      .expect(201);

    expect(response.body.approval).toMatchObject({
      id: approval.id,
      status: "PENDING",
      ruleId: "IAM-AZ-001",
      requestedBy: REQUESTER_EMAIL,
      requestedByUserId: REQUESTER_ID,
    });

    expect(prismaMock.iamRemediationApproval.create).toHaveBeenCalledWith({
      data: expect.objectContaining({
        requestedBy: REQUESTER_EMAIL,
        requestedByUserId: REQUESTER_ID,
      }),
    });
  });

  it("should reject a request when the cloud identity does not belong to the account", async () => {
    prismaMock.cloudIdentity.findFirst.mockResolvedValue(null);

    const response = await request(app)
      .post("/api/iam/approvals")
      .set(authAs("SECURITY_ANALYST"))
      .send({
        cloudAccountId: "11111111-1111-4111-8111-111111111111",
        cloudIdentityId: "22222222-2222-4222-8222-222222222222",
        ruleId: "IAM-AZ-001",
        recommendationTitle: "Remove excessive permissions",
        requestReason:
          "Requesting approval to reduce excessive IAM permissions.",
      })
      .expect(404);

    expect(response.body.error).toBe(
      "Cloud identity not found in this cloud account.",
    );
    expect(prismaMock.iamRemediationApproval.create).not.toHaveBeenCalled();
  });

  it("should reject a request with an invalid reason", async () => {
    await request(app)
      .post("/api/iam/approvals")
      .set(authAs("SECURITY_ANALYST"))
      .send({
        cloudAccountId: "11111111-1111-4111-8111-111111111111",
        cloudIdentityId: "22222222-2222-4222-8222-222222222222",
        ruleId: "IAM-AZ-001",
        recommendationTitle: "Remove excessive permissions",
        requestReason: "Too short",
      })
      .expect(400);

    expect(prismaMock.iamRemediationApproval.create).not.toHaveBeenCalled();
  });

  it("should reject a request when the cloud account does not belong to the organization", async () => {
    prismaMock.cloudAccount.findFirst.mockResolvedValue(null);

    const response = await request(app)
      .post("/api/iam/approvals")
      .set(authAs("SECURITY_ANALYST"))
      .send({
        cloudAccountId: "11111111-1111-4111-8111-111111111111",
        cloudIdentityId: "22222222-2222-4222-8222-222222222222",
        ruleId: "IAM-AZ-001",
        recommendationTitle: "Remove excessive permissions",
        requestReason:
          "Requesting approval to reduce excessive IAM permissions.",
      })
      .expect(404);

    expect(response.body.error).toBe("Cloud account not found.");
    expect(prismaMock.iamRemediationApproval.create).not.toHaveBeenCalled();
  });

  it("should list approval requests for a cloud account", async () => {
    const approvals = [
      {
        id: "33333333-3333-4333-8333-333333333333",
        cloudAccountId: "11111111-1111-4111-8111-111111111111",
        cloudIdentityId: "22222222-2222-4222-8222-222222222222",
        ruleId: "IAM-AZ-001",
        recommendationTitle: "Remove excessive permissions",
        requestedBy: REQUESTER_EMAIL,
        requestReason:
          "Requesting approval to reduce excessive IAM permissions.",
        status: "PENDING",
        cloudIdentity: {
          id: "22222222-2222-4222-8222-222222222222",
          displayName: "Demo Identity",
          identityType: "SERVICE_PRINCIPAL",
        },
      },
    ];

    prismaMock.iamRemediationApproval.findMany.mockResolvedValue(approvals);

    const response = await request(app)
      .get("/api/iam/approvals")
      .set(authAs("VIEWER"))
      .query({
        cloudAccountId: "11111111-1111-4111-8111-111111111111",
      })
      .expect(200);

    expect(response.body.total).toBe(1);
    expect(response.body.approvals).toHaveLength(1);
    expect(response.body.approvals[0].status).toBe("PENDING");
    expect(response.body.approvals[0].cloudIdentity.displayName).toBe(
      "Demo Identity",
    );
  });

  it("should approve a pending remediation request as ADMIN", async () => {
    const approval = {
      id: "33333333-3333-4333-8333-333333333333",
      cloudAccountId: "11111111-1111-4111-8111-111111111111",
      cloudIdentityId: "22222222-2222-4222-8222-222222222222",
      ruleId: "IAM-AZ-001",
      recommendationTitle: "Remove excessive permissions",
      requestedBy: REQUESTER_EMAIL,
      requestedByUserId: REQUESTER_ID,
      requestReason: "Requesting approval to reduce excessive IAM permissions.",
      status: "PENDING",
    };

    const updatedApproval = {
      ...approval,
      status: "APPROVED",
      reviewedBy: ADMIN_EMAIL,
      reviewedByUserId: ADMIN_ID,
      reviewComment: "Approved after reviewing the recommendation.",
      reviewedAt: new Date().toISOString(),
      cloudIdentity: {
        id: approval.cloudIdentityId,
        displayName: "Demo Identity",
        identityType: "SERVICE_PRINCIPAL",
      },
    };

    prismaMock.iamRemediationApproval.findFirst.mockResolvedValueOnce(approval);
    prismaMock.iamRemediationApproval.findUnique.mockResolvedValueOnce(
      updatedApproval,
    );

    const response = await request(app)
      .patch(`/api/iam/approvals/${approval.id}/decision`)
      .set(authAs("ADMIN", { id: ADMIN_ID, email: ADMIN_EMAIL }))
      .send({
        action: "APPROVE",
        reviewComment: "Approved after reviewing the recommendation.",
      })
      .expect(200);

    expect(response.body.approval.status).toBe("APPROVED");
    expect(response.body.approval.reviewedBy).toBe(ADMIN_EMAIL);

    expect(prismaMock.iamRemediationApproval.updateMany).toHaveBeenCalledWith(
      expect.objectContaining({
        where: {
          id: approval.id,
          status: "PENDING",
        },
        data: expect.objectContaining({
          status: "APPROVED",
          reviewedBy: ADMIN_EMAIL,
          reviewedByUserId: ADMIN_ID,
        }),
      }),
    );
  });

  it("should reject a pending remediation request as ADMIN", async () => {
    const approval = {
      id: "44444444-4444-4444-8444-444444444444",
      requestedBy: REQUESTER_EMAIL,
      requestedByUserId: REQUESTER_ID,
      status: "PENDING",
    };

    const updatedApproval = {
      ...approval,
      status: "REJECTED",
      reviewedBy: ADMIN_EMAIL,
      reviewedByUserId: ADMIN_ID,
      reviewComment: "Insufficient justification.",
    };

    prismaMock.iamRemediationApproval.findFirst.mockResolvedValueOnce(approval);
    prismaMock.iamRemediationApproval.findUnique.mockResolvedValueOnce(
      updatedApproval,
    );

    const response = await request(app)
      .patch(`/api/iam/approvals/${approval.id}/decision`)
      .set(authAs("ADMIN", { id: ADMIN_ID, email: ADMIN_EMAIL }))
      .send({
        action: "REJECT",
        reviewComment: "Insufficient justification.",
      })
      .expect(200);

    expect(response.body.approval.status).toBe("REJECTED");
    expect(response.body.approval.reviewedBy).toBe(ADMIN_EMAIL);

    expect(prismaMock.iamRemediationApproval.updateMany).toHaveBeenCalledWith(
      expect.objectContaining({
        where: {
          id: approval.id,
          status: "PENDING",
        },
        data: expect.objectContaining({
          status: "REJECTED",
          reviewedBy: ADMIN_EMAIL,
          reviewedByUserId: ADMIN_ID,
        }),
      }),
    );
  });

  it("should prevent a requester from reviewing their own approval request", async () => {
    const approval = {
      id: "55555555-5555-4555-8555-555555555555",
      requestedBy: ADMIN_EMAIL,
      requestedByUserId: ADMIN_ID,
      status: "PENDING",
    };

    prismaMock.iamRemediationApproval.findFirst.mockResolvedValueOnce(approval);

    const response = await request(app)
      .patch(`/api/iam/approvals/${approval.id}/decision`)
      .set(authAs("ADMIN", { id: ADMIN_ID, email: ADMIN_EMAIL }))
      .send({
        action: "APPROVE",
        reviewComment: "Self-review attempt.",
      })
      .expect(403);

    expect(response.body.error).toBe(
      "Requesters cannot review their own approval requests.",
    );

    expect(prismaMock.iamRemediationApproval.updateMany).not.toHaveBeenCalled();
  });

  it("should return 404 when the approval request does not exist", async () => {
    prismaMock.iamRemediationApproval.findFirst.mockResolvedValueOnce(null);

    const response = await request(app)
      .patch("/api/iam/approvals/66666666-6666-4666-8666-666666666666/decision")
      .set(authAs("ADMIN", { id: ADMIN_ID, email: ADMIN_EMAIL }))
      .send({
        action: "APPROVE",
      })
      .expect(404);

    expect(response.body.error).toBe("Approval request not found.");

    expect(prismaMock.iamRemediationApproval.updateMany).not.toHaveBeenCalled();
  });

  it("should prevent a decision on an already reviewed request", async () => {
    const approval = {
      id: "77777777-7777-4777-8777-777777777777",
      requestedBy: REQUESTER_EMAIL,
      requestedByUserId: REQUESTER_ID,
      status: "APPROVED",
    };

    prismaMock.iamRemediationApproval.findFirst.mockResolvedValueOnce(approval);

    const response = await request(app)
      .patch(`/api/iam/approvals/${approval.id}/decision`)
      .set(authAs("ADMIN", { id: ADMIN_ID, email: ADMIN_EMAIL }))
      .send({
        action: "REJECT",
      })
      .expect(409);

    expect(response.body.error).toBe(
      "This approval request has already been decided or cancelled.",
    );

    expect(prismaMock.iamRemediationApproval.updateMany).not.toHaveBeenCalled();
  });

  it("should prevent concurrent decisions on the same approval request", async () => {
    const approval = {
      id: "88888888-8888-4888-8888-888888888888",
      requestedBy: REQUESTER_EMAIL,
      requestedByUserId: REQUESTER_ID,
      status: "PENDING",
    };

    prismaMock.iamRemediationApproval.findFirst.mockResolvedValueOnce(approval);

    prismaMock.iamRemediationApproval.updateMany.mockResolvedValueOnce({
      count: 0,
    });

    const response = await request(app)
      .patch(`/api/iam/approvals/${approval.id}/decision`)
      .set(authAs("ADMIN", { id: ADMIN_ID, email: ADMIN_EMAIL }))
      .send({
        action: "APPROVE",
      })
      .expect(409);

    expect(response.body.error).toBe(
      "This approval request has already been decided or cancelled.",
    );

    expect(prismaMock.iamRemediationApproval.updateMany).toHaveBeenCalledWith(
      expect.objectContaining({
        where: {
          id: approval.id,
          status: "PENDING",
        },
      }),
    );
  });

  it("should allow the requester to cancel a pending approval request", async () => {
    const approval = {
      id: "99999999-9999-4999-8999-999999999999",
      requestedBy: REQUESTER_EMAIL,
      requestedByUserId: REQUESTER_ID,
      status: "PENDING",
    };

    const updatedApproval = {
      ...approval,
      status: "CANCELLED",
    };

    prismaMock.iamRemediationApproval.findFirst.mockResolvedValueOnce(approval);
    prismaMock.iamRemediationApproval.findUnique.mockResolvedValueOnce(
      updatedApproval,
    );

    prismaMock.iamRemediationApproval.updateMany.mockResolvedValueOnce({
      count: 1,
    });

    const response = await request(app)
      .patch(`/api/iam/approvals/${approval.id}/cancel`)
      .set(authAs("SECURITY_ANALYST"))
      .expect(200);

    expect(response.body.approval.status).toBe("CANCELLED");

    expect(prismaMock.iamRemediationApproval.updateMany).toHaveBeenCalledWith(
      expect.objectContaining({
        where: {
          id: approval.id,
          status: "PENDING",
        },
        data: expect.objectContaining({
          status: "CANCELLED",
        }),
      }),
    );
  });

  it("should prevent another user from cancelling an approval request", async () => {
    const approval = {
      id: "aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa",
      requestedBy: REQUESTER_EMAIL,
      requestedByUserId: REQUESTER_ID,
      status: "PENDING",
    };

    prismaMock.iamRemediationApproval.findFirst.mockResolvedValueOnce(approval);

    const response = await request(app)
      .patch(`/api/iam/approvals/${approval.id}/cancel`)
      .set(authAs("ADMIN", { id: ADMIN_ID, email: ADMIN_EMAIL }))
      .expect(403);

    expect(response.body.error).toBe(
      "Only the original requester can cancel this request.",
    );

    expect(prismaMock.iamRemediationApproval.updateMany).not.toHaveBeenCalled();
  });

  it("should prevent cancellation of an already decided request", async () => {
    const approval = {
      id: "bbbbbbbb-bbbb-4bbb-8bbb-bbbbbbbbbbbb",
      requestedBy: REQUESTER_EMAIL,
      requestedByUserId: REQUESTER_ID,
      status: "APPROVED",
    };

    prismaMock.iamRemediationApproval.findFirst.mockResolvedValueOnce(approval);

    const response = await request(app)
      .patch(`/api/iam/approvals/${approval.id}/cancel`)
      .set(authAs("SECURITY_ANALYST"))
      .expect(409);

    expect(response.body.error).toBe(
      "Only pending approval requests can be cancelled.",
    );

    expect(prismaMock.iamRemediationApproval.updateMany).not.toHaveBeenCalled();
  });

  it("should create a verification record for an approved request", async () => {
    const approvalId = "33333333-3333-4333-8333-333333333333";

    const verification = {
      id: "44444444-4444-4444-8444-444444444444",
      approvalId,
      verifiedBy: REQUESTER_EMAIL,
      verifiedByUserId: REQUESTER_ID,
      status: "PENDING",
      evidence: "Cloud configuration checked.",
      notes: "Ready for verification.",
    };

    prismaMock.iamRemediationApproval.findFirst.mockResolvedValue({
      id: approvalId,
      status: "APPROVED",
    });

    prismaMock.iamRemediationVerification.create.mockResolvedValue(
      verification,
    );

    const response = await request(app)
      .post(`/api/iam/approvals/${approvalId}/verifications`)
      .set(authAs("SECURITY_ANALYST"))
      .send({
        evidence: "Cloud configuration checked.",
        notes: "Ready for verification.",
      })
      .expect(201);

    expect(response.body.verification).toMatchObject({
      id: verification.id,
      approvalId,
      status: "PENDING",
      verifiedBy: REQUESTER_EMAIL,
      verifiedByUserId: REQUESTER_ID,
    });

    expect(prismaMock.iamRemediationVerification.create).toHaveBeenCalledTimes(
      1,
    );
  });

  it("should reject verification for a pending approval request", async () => {
    const approvalId = "33333333-3333-4333-8333-333333333333";

    prismaMock.iamRemediationApproval.findFirst.mockResolvedValue({
      id: approvalId,
      status: "PENDING",
    });

    const response = await request(app)
      .post(`/api/iam/approvals/${approvalId}/verifications`)
      .set(authAs("SECURITY_ANALYST"))
      .send({
        evidence: "Configuration checked.",
      })
      .expect(409);

    expect(response.body.error).toBe(
      "Only approved remediation requests can be verified.",
    );

    expect(prismaMock.iamRemediationVerification.create).not.toHaveBeenCalled();
  });

  it("should reject verification for a rejected approval request", async () => {
    const approvalId = "33333333-3333-4333-8333-333333333333";

    prismaMock.iamRemediationApproval.findFirst.mockResolvedValue({
      id: approvalId,
      status: "REJECTED",
    });

    const response = await request(app)
      .post(`/api/iam/approvals/${approvalId}/verifications`)
      .set(authAs("SECURITY_ANALYST"))
      .send({
        evidence: "Configuration checked.",
      })
      .expect(409);

    expect(response.body.error).toBe(
      "Only approved remediation requests can be verified.",
    );

    expect(prismaMock.iamRemediationVerification.create).not.toHaveBeenCalled();
  });

  it("should return 404 when the approval request does not exist", async () => {
    const approvalId = "33333333-3333-4333-8333-333333333333";

    prismaMock.iamRemediationApproval.findFirst.mockResolvedValue(null);

    const response = await request(app)
      .post(`/api/iam/approvals/${approvalId}/verifications`)
      .set(authAs("SECURITY_ANALYST"))
      .send({
        evidence: "Configuration checked.",
      })
      .expect(404);

    expect(response.body.error).toBe("Approval request not found.");

    expect(prismaMock.iamRemediationVerification.create).not.toHaveBeenCalled();
  });

  it("should retrieve verification history for an approval request", async () => {
    const approvalId = "33333333-3333-4333-8333-333333333333";

    const verifications = [
      {
        id: "44444444-4444-4444-8444-444444444444",
        approvalId,
        verifiedBy: REQUESTER_EMAIL,
        status: "SUCCESSFUL",
        evidence: "Permissions successfully reviewed.",
      },
      {
        id: "55555555-5555-4555-8555-555555555555",
        approvalId,
        verifiedBy: REQUESTER_EMAIL,
        status: "FAILED",
        evidence: "Excessive permissions remain.",
      },
    ];

    prismaMock.iamRemediationApproval.findFirst.mockResolvedValue({
      id: approvalId,
    });

    prismaMock.iamRemediationVerification.findMany.mockResolvedValue(
      verifications,
    );

    const response = await request(app)
      .get(`/api/iam/approvals/${approvalId}/verifications`)
      .set(authAs("VIEWER"))
      .expect(200);

    expect(response.body.total).toBe(2);
    expect(response.body.verifications).toHaveLength(2);
    expect(response.body.verifications[0].status).toBe("SUCCESSFUL");

    expect(
      prismaMock.iamRemediationVerification.findMany,
    ).toHaveBeenCalledTimes(1);
  });

  it("should return 404 when the approval does not exist in verification history", async () => {
    const approvalId = "33333333-3333-4333-8333-333333333333";

    prismaMock.iamRemediationApproval.findFirst.mockResolvedValue(null);

    const response = await request(app)
      .get(`/api/iam/approvals/${approvalId}/verifications`)
      .set(authAs("VIEWER"))
      .expect(404);

    expect(response.body.error).toBe("Approval request not found.");

    expect(
      prismaMock.iamRemediationVerification.findMany,
    ).not.toHaveBeenCalled();
  });

  it("should mark a pending verification as successful", async () => {
    const verificationId = "44444444-4444-4444-8444-444444444444";
    const approvalId = "33333333-3333-4333-8333-333333333333";

    const pendingVerification = {
      id: verificationId,
      approvalId,
      verifiedBy: REQUESTER_EMAIL,
      status: "PENDING",
    };

    const updatedVerification = {
      ...pendingVerification,
      status: "SUCCESSFUL",
      evidence: "Cloud permissions checked and corrected.",
      notes: "Verification completed successfully.",
      verifiedAt: new Date(),
    };

    prismaMock.iamRemediationVerification.findFirst.mockResolvedValueOnce(
      pendingVerification,
    );
    prismaMock.iamRemediationVerification.findUnique.mockResolvedValueOnce(
      updatedVerification,
    );

    prismaMock.iamRemediationVerification.updateMany.mockResolvedValue({
      count: 1,
    });

    const response = await request(app)
      .patch(`/api/iam/verifications/${verificationId}`)
      .set(authAs("SECURITY_ANALYST"))
      .send({
        status: "SUCCESSFUL",
        evidence: "Cloud permissions checked and corrected.",
        notes: "Verification completed successfully.",
      })
      .expect(200);

    expect(response.body.verification.status).toBe("SUCCESSFUL");

    expect(
      prismaMock.iamRemediationVerification.updateMany,
    ).toHaveBeenCalledTimes(1);
  });

  it("should mark a pending verification as failed", async () => {
    const verificationId = "44444444-4444-4444-8444-444444444444";
    const approvalId = "33333333-3333-4333-8333-333333333333";

    const pendingVerification = {
      id: verificationId,
      approvalId,
      verifiedBy: REQUESTER_EMAIL,
      status: "PENDING",
    };

    const updatedVerification = {
      ...pendingVerification,
      status: "FAILED",
      evidence: "The excessive permissions still exist.",
      notes: "Remediation requires further action.",
      verifiedAt: new Date(),
    };

    prismaMock.iamRemediationVerification.findFirst.mockResolvedValueOnce(
      pendingVerification,
    );
    prismaMock.iamRemediationVerification.findUnique.mockResolvedValueOnce(
      updatedVerification,
    );

    prismaMock.iamRemediationVerification.updateMany.mockResolvedValue({
      count: 1,
    });

    const response = await request(app)
      .patch(`/api/iam/verifications/${verificationId}`)
      .set(authAs("SECURITY_ANALYST"))
      .send({
        status: "FAILED",
        evidence: "The excessive permissions still exist.",
        notes: "Remediation requires further action.",
      })
      .expect(200);

    expect(response.body.verification.status).toBe("FAILED");

    expect(
      prismaMock.iamRemediationVerification.updateMany,
    ).toHaveBeenCalledTimes(1);
  });

  it("should return 404 when the verification does not exist", async () => {
    const verificationId = "44444444-4444-4444-8444-444444444444";

    prismaMock.iamRemediationVerification.findFirst.mockResolvedValueOnce(null);

    const response = await request(app)
      .patch(`/api/iam/verifications/${verificationId}`)
      .set(authAs("SECURITY_ANALYST"))
      .send({
        status: "SUCCESSFUL",
      })
      .expect(404);

    expect(response.body.error).toBe("Verification record not found.");

    expect(
      prismaMock.iamRemediationVerification.updateMany,
    ).not.toHaveBeenCalled();
  });

  it("should reject updates to an already completed verification", async () => {
    const verificationId = "44444444-4444-4444-8444-444444444444";

    prismaMock.iamRemediationVerification.findFirst.mockResolvedValueOnce({
      id: verificationId,
      status: "SUCCESSFUL",
    });

    const response = await request(app)
      .patch(`/api/iam/verifications/${verificationId}`)
      .set(authAs("SECURITY_ANALYST"))
      .send({
        status: "FAILED",
      })
      .expect(409);

    expect(response.body.error).toBe(
      "Only pending verification records can be updated.",
    );

    expect(
      prismaMock.iamRemediationVerification.updateMany,
    ).not.toHaveBeenCalled();
  });

  it("should reject an update when another request has already completed the verification", async () => {
    const verificationId = "44444444-4444-4444-8444-444444444444";

    prismaMock.iamRemediationVerification.findFirst.mockResolvedValueOnce({
      id: verificationId,
      status: "PENDING",
    });

    prismaMock.iamRemediationVerification.updateMany.mockResolvedValueOnce({
      count: 0,
    });

    const response = await request(app)
      .patch(`/api/iam/verifications/${verificationId}`)
      .set(authAs("SECURITY_ANALYST"))
      .send({
        status: "SUCCESSFUL",
      })
      .expect(409);

    expect(response.body.error).toBe(
      "Only pending verification records can be updated.",
    );
  });
});