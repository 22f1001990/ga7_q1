const express = require("express");

const app = express();
app.use(express.json());

const PORT = process.env.PORT || 3000;

function isFullSha(ref) {
  return /^[0-9a-f]{40}$/.test(ref);
}

function evaluateReleaseGate(body) {
  const violations = [];

  const workflow = body.workflow || {};
  const image = body.image || {};

  // 1. Permissions must be exactly:
  // contents: read
  // packages: write
  // id-token: none
  const permissions = workflow.permissions || {};

  const expectedPermissions = {
    contents: "read",
    packages: "write",
    "id-token": "none"
  };

  const permissionKeys = Object.keys(permissions);
  const expectedKeys = Object.keys(expectedPermissions);

  const permissionsValid =
    permissionKeys.length === expectedKeys.length &&
    expectedKeys.every(
      key => permissions[key] === expectedPermissions[key]
    );

  if (!permissionsValid) {
    violations.push("EXCESS_PERMISSION");
  }

  // 2. Pull requests must use pull_request, not pull_request_target.
  // Tests, matrix and failFast requirements also apply to PRs.
  if (body.event === "pull_request") {
  if (workflow.trigger !== "pull_request") {
    violations.push("UNSAFE_PR_TRIGGER");
    }

   if (
     workflow.testsPassed !== true ||
     workflow.matrixComplete !== true ||
      workflow.failFast !== false
    ) {
     violations.push("TESTS_INCOMPLETE");
    }
  }
  // Pull-request trigger safety
    if (body.event === "pull_request") {
        if (workflow.trigger !== "pull_request") {
            violations.push("UNSAFE_PR_TRIGGER");
        }
    }

    // Tests are required for every release
    if (
        workflow.testsPassed !== true ||
        workflow.matrixComplete !== true ||
        workflow.failFast !== false
    ) {
        violations.push("TESTS_INCOMPLETE");
    }

  // 3. Action pinning
  const actions = Array.isArray(workflow.actions)
    ? workflow.actions
    : [];

  for (const action of actions) {
    if (action.owner === "actions") {
      // Official actions may use tags such as v4.
      continue;
    }

    if (!isFullSha(action.ref || "")) {
      violations.push("MUTABLE_ACTION");
      break;
    }
  }

  // 4. Image hardening
  if (image.multiStage !== true) {
    violations.push("SINGLE_STAGE_IMAGE");
  }

  if (image.runsAsRoot !== false) {
    violations.push("ROOT_RUNTIME");
  }

  if (
    image.secretMode !== "none" &&
    image.secretMode !== "buildkit"
  ) {
    violations.push("SECRET_IN_LAYER");
  }

  if (image.criticalVulnerabilities !== 0) {
    violations.push("CRITICAL_CVE");
  }

  if (image.digestPinned !== true) {
    violations.push("UNPINNED_IMAGE");
  }

  // 5. Production-specific rules
  if (body.target === "production") {
    if (
      body.event !== "push" ||
      workflow.trigger !== "push" ||
      body.ref !== "refs/heads/main"
    ) {
      violations.push("INVALID_PRODUCTION_REF");
    }

    if (workflow.environmentApproval !== true) {
      violations.push("APPROVAL_REQUIRED");
    }
  }

  return {
    decision: violations.length === 0 ? "promote" : "block",
    violations
  };
}

app.post("/release-gate", (req, res) => {
  try {
    const result = evaluateReleaseGate(req.body);
    res.json(result);
  } catch (err) {
    // Keep the endpoint deterministic even for malformed input.
    res.status(200).json({
      decision: "block",
      violations: ["EXCESS_PERMISSION"]
    });
  }
});

app.listen(PORT, () => {
  console.log(`Release Gate listening on port ${PORT}`);
});