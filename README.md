# swagger-docs-basic-auth-middleware

Middleware reutilizable para proteger Swagger Docs con:

- Login HTML para `/docs`
- Cookie HttpOnly de sesion
- Fallback Basic Auth para otras rutas protegidas

- https://www.npmjs.com/package/swagger-docs-basic-auth-middleware?activeTab=readme

## Instalacion

```bash
npm install swagger-docs-basic-auth-middleware
```



## Uso rapido (Express)

```ts
import express from 'express';
import { createSwaggerDocsAuthMiddleware } from 'swagger-docs-basic-auth-middleware';

const app = express();
app.use(express.urlencoded({ extended: false }));

const swaggerAuth = createSwaggerDocsAuthMiddleware({
  credentials: {
    username: process.env.SWAGGER_USER ?? '',
    password: process.env.SWAGGER_PASSWORD ?? ''
  },
  serverPath: process.env.SERVER_PATH,
  docsPath: '/docs',
  branding: {
    appName: 'Gateway Docs'
  }
});

app.use('/docs', swaggerAuth);
```

## Uso en NestJS

```ts
import { Logger, MiddlewareConsumer, Module, NestModule } from '@nestjs/common';
import { ConfigService } from '@nestjs/config';
import { createSwaggerDocsAuthMiddleware } from 'swagger-docs-basic-auth-middleware';

@Module({})
export class SecurityModule implements NestModule {
  constructor(
    private readonly configService: ConfigService,
    private readonly logger: Logger
  ) {}

  configure(consumer: MiddlewareConsumer): void {
    const middleware = createSwaggerDocsAuthMiddleware({
      credentials: {
        username: this.configService.getOrThrow<string>('SWAGGER_USER'),
        password: this.configService.getOrThrow<string>('SWAGGER_PASSWORD')
      },
      serverPath: this.configService.get<string>('SERVER_PATH'),
      docsPath: '/docs',
      logger: {
        debug: (message) => this.logger.debug(message),
        error: (message) => this.logger.error(message)
      }
    });

    consumer.apply(middleware).forRoutes('/docs');
  }
}
```

`docsPath` y `forRoutes(...)` deben apuntar al mismo endpoint de Swagger.

## API

```ts
createSwaggerDocsAuthMiddleware(options: SwaggerDocsAuthOptions): RequestHandler
```

Opciones principales:

- `credentials.username`: usuario requerido
- `credentials.password`: clave requerida
- `serverPath`: prefijo global (ej. `/gateway`)
- `docsPath`: por defecto `/docs`
- `cookieName`: por defecto `swagger_docs_auth`
- `logger.debug/error`: adaptador de logs opcional
- `branding`: textos y assets del login

## Opciones de branding

Puedes personalizar completamente los textos y assets del formulario de login con `branding`.

```ts
branding?: {
  appName?: string;
  loginTitle?: string;
  loginSubtitle?: string;
  loginErrorMessage?: string;
  usernameLabel?: string;
  passwordLabel?: string;
  submitButtonLabel?: string;
  faviconHref?: string;
  logoHref?: string;
}
```

Valores por defecto:

- `appName`: `Docs`
- `loginTitle`: `Acceder a Docs`
- `loginSubtitle`: `Autenticacion requerida para la documentacion.`
- `loginErrorMessage`: `Credenciales invalidas. Intenta nuevamente.`
- `usernameLabel`: `Nombre de usuario`
- `passwordLabel`: `Contrasena`
- `submitButtonLabel`: `Entrar`
- `faviconHref`: sin valor por defecto (si no se define, no se renderiza favicon)
- `logoHref`: sin valor por defecto (si no se define, no se renderiza logo)

Ejemplo completo de personalizacion:

```ts
const swaggerAuth = createSwaggerDocsAuthMiddleware({
  credentials: {
    username: process.env.SWAGGER_USER ?? '',
    password: process.env.SWAGGER_PASSWORD ?? ''
  },
  docsPath: '/docs',
  branding: {
    appName: 'Portal Tecnico',
    loginTitle: 'Ingresar a Swagger',
    loginSubtitle: 'Solo personal autorizado.',
    loginErrorMessage: 'Usuario o contrasena incorrectos.',
    usernameLabel: 'Usuario',
    passwordLabel: 'Clave',
    submitButtonLabel: 'Iniciar sesion',
    faviconHref: '/assets/favicon.png',
    logoHref: '/assets/logo.svg'
  }
});
```

## Vista rapida del resultado

Sin branding personalizado:

- Titulo: Acceder a Docs
- Subtitulo: Autenticacion requerida para la documentacion.
- Labels: Nombre de usuario / Contrasena
- Boton: Entrar

Con branding personalizado:

- Titulo: el que definas en `loginTitle`
- Subtitulo: el que definas en `loginSubtitle`
- Labels: los que definas en `usernameLabel` y `passwordLabel`
- Boton: el que definas en `submitButtonLabel`
- Identidad visual: `logoHref`, `faviconHref` y `appName`

Preset recomendado para entorno corporativo:

```ts
branding: {
  appName: 'Portal Interno',
  loginTitle: 'Acceso a Documentacion',
  loginSubtitle: 'Requiere credenciales corporativas.',
  loginErrorMessage: 'Credenciales invalidas.',
  usernameLabel: 'Usuario corporativo',
  passwordLabel: 'Contrasena corporativa',
  submitButtonLabel: 'Ingresar',
  faviconHref: '/assets/corp-favicon.png',
  logoHref: '/assets/corp-logo.svg'
}
```

## Troubleshooting

### No carga logo o favicon

Sintoma:

- El formulario aparece, pero el logo esta roto o no se ve el favicon.

Causa comun:

- `logoHref` o `faviconHref` apuntan a rutas que no estan siendo servidas por tu app.

Nota:

- Si no defines estos campos, el middleware no intenta cargar ningun asset por defecto.

Solucion:

1. Verifica que esos archivos existan y se puedan abrir desde el navegador.
2. Si usas NestJS, sirve assets estaticos (por ejemplo con `ServeStaticModule`) o apunta a una URL publica.
3. Si tienes `serverPath`, valida que la ruta final no quede duplicada o incompleta.

Ejemplo:

- Con `serverPath: '/api'`, el default intenta usar `/api/static/images/...`.

### Muestra JSON 401 y no formulario HTML

Sintoma:

- Respuesta: `{"statusCode":401,"message":"Authentication required."}`

Causa comun:

- `docsPath` no coincide con la ruta protegida en `app.use(...)` o `forRoutes(...)`.

Solucion:

1. Alinea ambas rutas exactamente.
2. Si Swagger esta en `/api/docs`, usa `docsPath: '/api/docs'` y protege `/api/docs`.

### Login correcto pero redirecciona a ruta inesperada

Sintoma:

- Ingresas credenciales validas y redirige a una ruta distinta a la esperada.

Causa comun:

- El `next` enviado no pertenece al `docsPath` configurado y se sanea automaticamente.

Solucion:

1. Asegura que el endpoint y assets de Swagger cuelguen de `docsPath`.
2. Usa un `docsPath` unico y consistente para todo el modulo.

### El cookie no persiste en HTTPS/proxy

Sintoma:

- Te autenticas, pero al siguiente request vuelve a pedir login.

Causa comun:

- Proxy o balanceador no propaga correctamente `x-forwarded-proto: https`.

Solucion:

1. Configura tu proxy para enviar `x-forwarded-proto`.
2. Verifica en network del navegador que el `Set-Cookie` llegue y no sea bloqueado.

## Desarrollo local

```bash
npm install
npm run build
npm run test
```

## Publicar en npm

1. Actualiza version en `package.json`.
2. Inicia sesion:

```bash
npm login
```

3. Publica:

```bash
npm publish --access public
```

Si publicas en un registro privado, ajusta `.npmrc` y usa el scope correspondiente.
