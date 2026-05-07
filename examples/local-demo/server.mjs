import express from "express";
import { createSwaggerDocsAuthMiddleware } from "../../dist/index.js";

const app = express();
const port = Number(process.env.PORT ?? 3030);

app.use(express.urlencoded({ extended: false }));

const swaggerAuth = createSwaggerDocsAuthMiddleware({
  credentials: {
    username: process.env.SWAGGER_USER ?? "admin",
    password: process.env.SWAGGER_PASSWORD ?? "admin123",
  },
  docsPath: ["/docs", "/docs-json"],
  branding: {
    appName: "Local Swagger Demo",
    loginTitle: "Acceso local a Swagger",
    loginSubtitle: "Usa tus credenciales para entrar a la documentacion.",
    usernameLabel: "Usuario",
    passwordLabel: "Contrasena",
    submitButtonLabel: "Entrar",
  },
});

app.use("/docs", swaggerAuth);
app.use("/docs-json", swaggerAuth);

app.get("/docs", (_req, res) => {
  res.status(200).send(`
    <!doctype html>
    <html lang="es">
      <head><meta charset="utf-8"><title>Docs demo</title></head>
      <body style="font-family: sans-serif; padding: 24px;">
        <h1>Swagger docs demo</h1>
        <p>El middleware ya valido tu sesion correctamente.</p>
      </body>
    </html>
  `);
});

app.get("/docs-json", (_req, res) => {
  res.status(200).send(`
    <!doctype html>
    <html lang="es">
      <head><meta charset="utf-8"><title>Docs JSON demo</title></head>
      <body style="font-family: sans-serif; padding: 24px;">
        <h1>Swagger docs JSON demo</h1>
        <p>El middleware ya valido tu sesion correctamente.</p>
      </body>
    </html>
  `);
});

app.get("/health", (_req, res) => {
  res.json({ ok: true });
});

app.listen(port, () => {
  console.log(`Demo local disponible en http://localhost:${port}/docs`);
  console.log("Credenciales por defecto: admin / admin123");
});
