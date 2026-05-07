import express from "express";
import request from "supertest";
import { describe, expect, it } from "vitest";
import { createSwaggerDocsAuthMiddleware } from "../src/index";

function createTestApp() {
  const app = express();
  app.use(express.urlencoded({ extended: false }));

  const middleware = createSwaggerDocsAuthMiddleware({
    credentials: {
      username: "admin",
      password: "secret123",
    },
  });

  app.use("/docs", middleware);

  app.get("/docs", (_req, res) => {
    res.status(200).send("Swagger docs");
  });

  app.get("/docs/swagger-ui.css", (_req, res) => {
    res.status(200).send("/* css */");
  });

  app.get("/internal/status", middleware, (_req, res) => {
    res.status(200).json({ ok: true });
  });

  return app;
}

describe("createSwaggerDocsAuthMiddleware", () => {
  it("renders login HTML for docs route when not authenticated", async () => {
    const app = createTestApp();
    const response = await request(app).get("/docs");

    expect(response.status).toBe(401);
    expect(response.type).toContain("text/html");
    expect(response.text).toContain("Acceder a Docs");
    expect(response.text).toContain('id="password-toggle"');
  });

  it("sets cookie and redirects after valid login", async () => {
    const app = createTestApp();
    const response = await request(app)
      .post("/docs")
      .type("form")
      .send({ username: "admin", password: "secret123", next: "/docs" });

    expect(response.status).toBe(302);
    expect(response.headers.location).toBe("/docs");
    expect(response.headers["set-cookie"]).toBeDefined();
  });

  it("allows docs route with valid auth cookie", async () => {
    const app = createTestApp();
    const loginResponse = await request(app)
      .post("/docs")
      .type("form")
      .send({ username: "admin", password: "secret123", next: "/docs" });

    const cookies = loginResponse.headers["set-cookie"];
    const response = await request(app).get("/docs").set("Cookie", cookies);

    expect(response.status).toBe(200);
    expect(response.text).toBe("Swagger docs");
  });

  it("allows docs static asset with valid auth cookie", async () => {
    const app = createTestApp();
    const loginResponse = await request(app)
      .post("/docs")
      .type("form")
      .send({ username: "admin", password: "secret123", next: "/docs" });

    const cookies = loginResponse.headers["set-cookie"];
    const response = await request(app)
      .get("/docs/swagger-ui.css")
      .set("Cookie", cookies);

    expect(response.status).toBe(200);
    expect(response.text).toBe("/* css */");
  });

  it("returns 401 JSON on non-doc route without valid basic auth header", async () => {
    const app = createTestApp();
    const response = await request(app).get("/internal/status");

    expect(response.status).toBe(401);
    expect(response.body).toEqual({
      statusCode: 401,
      message: "Authentication required.",
    });
  });

  it("allows non-doc route with valid basic auth header", async () => {
    const app = createTestApp();
    const authorization = `Basic ${Buffer.from("admin:secret123").toString("base64")}`;
    const response = await request(app)
      .get("/internal/status")
      .set("Authorization", authorization);

    expect(response.status).toBe(200);
    expect(response.body).toEqual({ ok: true });
  });

  it("supports custom docsPath", async () => {
    const app = express();
    app.use(express.urlencoded({ extended: false }));

    const middleware = createSwaggerDocsAuthMiddleware({
      credentials: {
        username: "admin",
        password: "secret123",
      },
      docsPath: "/api/docs",
    });

    app.use("/api/docs", middleware);
    app.get("/api/docs", (_req, res) => {
      res.status(200).send("API docs");
    });

    const response = await request(app).get("/api/docs");
    expect(response.status).toBe(401);
    expect(response.type).toContain("text/html");
  });

  it("uses matching docs path for login action and redirect", async () => {
    const app = express();
    app.use(express.urlencoded({ extended: false }));

    const middleware = createSwaggerDocsAuthMiddleware({
      credentials: {
        username: "admin",
        password: "secret123",
      },
      docsPath: ["/docs", "/docs-json"],
    });

    app.use("/docs", middleware);
    app.use("/docs-json", middleware);

    app.get("/docs-json", (_req, res) => {
      res.status(200).send("Docs JSON");
    });

    const loginPage = await request(app).get("/docs-json");
    expect(loginPage.status).toBe(401);
    expect(loginPage.text).toContain('form method="post" action="/docs-json"');

    const loginResponse = await request(app)
      .post("/docs-json")
      .type("form")
      .send({ username: "admin", password: "secret123", next: "/docs-json" });

    expect(loginResponse.status).toBe(302);
    expect(loginResponse.headers.location).toBe("/docs-json");
  });
});
