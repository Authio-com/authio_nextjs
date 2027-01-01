import { afterEach, describe, expect, it } from "vitest";
import { authMiddleware } from "../src/middleware";

const PROJECT_ENV_BEFORE = process.env.AUTHIO_PROJECT_ID;

afterEach(() => {
  if (PROJECT_ENV_BEFORE === undefined) delete process.env.AUTHIO_PROJECT_ID;
  else process.env.AUTHIO_PROJECT_ID = PROJECT_ENV_BEFORE;
});

describe("authMiddleware project binding", () => {
  it("refuses to build when no project id is configured", () => {
    delete process.env.AUTHIO_PROJECT_ID;
    expect(() => authMiddleware()).toThrow(/AUTHIO_PROJECT_ID/);
  });

  it("builds with an explicit projectId or the allowAnyProject opt-out", () => {
    delete process.env.AUTHIO_PROJECT_ID;
    expect(() => authMiddleware({ projectId: "proj_test" })).not.toThrow();
    expect(() => authMiddleware({ allowAnyProject: true })).not.toThrow();
  });
});
