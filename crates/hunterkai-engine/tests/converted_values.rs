//! Values NestJS converts, or refuses, before it calls a handler, end to end through the binary:
//! what a built-in pipe lets through starts no flow, and every value no such pipe has seen starts
//! one.
//!
//! The cases of a pipe that a controller names are files of one synthetic application; those of a
//! pipe an application names for all its handlers, and of the fields such a pipe checks, are an
//! application each. One scan reports all cases of a test.

#![allow(clippy::unwrap_used, clippy::expect_used)]

mod common;

use common::{State, Tree, finding_rows, json_scan};

/// The head every case file starts with: imports, a sink, and names the cases use.
const HEAD: &str = r#"import { exec } from "node:child_process";
import {
  Body,
  Controller,
  DefaultValuePipe,
  Get,
  Headers,
  Injectable,
  Param,
  ParseArrayPipe,
  ParseBoolPipe,
  ParseDatePipe,
  ParseEnumPipe,
  ParseFloatPipe,
  ParseIntPipe,
  ParseUUIDPipe,
  Query,
  UsePipes,
} from "@nestjs/common";
import { reportPipe } from "./report-pipe";

enum Sail {
  Jib = "jib",
  Genoa = "genoa",
}

const jobId = new ParseUUIDPipe({ version: "4" });
const numbers = { items: Number, separator: ";" };

@Injectable()
class LenientPipe extends ParseIntPipe {
  async transform(value: string): Promise<any> {
    return value;
  }
}

function print(options: unknown) {
  exec("lp -o " + options);
}

"#;

/// The cases: a file name under `print/`, its controller, and whether it is reported.
const CASES: &[(&str, &str, bool)] = &[
    (
        "each-pipe",
        r#"@Controller("jobs")
export class JobsController {
  @Get(":a/:b/:c")
  find(
    @Param("a", ParseIntPipe) a: number,
    @Param("b", ParseUUIDPipe) b: string,
    @Param("c", new ParseEnumPipe(Sail)) c: Sail,
    @Query("d", ParseFloatPipe) d: number,
    @Query("e", new ParseBoolPipe({ optional: true })) e?: boolean,
    @Query("f", new DefaultValuePipe(1), ParseIntPipe) f?: number,
    @Query("g", ParseDatePipe) g?: Date,
  ) {
    print(a + b + c + d + e + f + g);
  }
}
"#,
        false,
    ),
    (
        "pipe-behind-a-name",
        r#"@Controller("jobs")
export class JobsController {
  @Get(":id/:report")
  find(@Param("id", jobId) id: string, @Param("report", reportPipe) report: string) {
    print(id + report);
  }
}
"#,
        false,
    ),
    (
        "list-of-numbers",
        r#"@Controller("jobs")
export class JobsController {
  @Get()
  find(
    @Query("ids", new ParseArrayPipe({ items: Number })) ids: number[],
    @Query("sizes", new ParseArrayPipe(numbers)) sizes: number[],
  ) {
    print(ids[0] + sizes[0]);
  }
}
"#,
        false,
    ),
    (
        "pipes-of-the-method",
        r#"@Controller("jobs")
export class JobsController {
  @Get(":id")
  @UsePipes(new ParseIntPipe())
  find(@Param("id") id: number) {
    print(id);
  }
}
"#,
        false,
    ),
    (
        "pipes-of-the-controller",
        r#"@Controller("jobs")
@UsePipes(ParseUUIDPipe)
export class JobsController {
  @Get(":id")
  find(@Param("id") id: string) {
    print(id);
  }
}
"#,
        false,
    ),
    (
        "no-pipe",
        r#"@Controller("jobs")
export class JobsController {
  @Get(":id")
  find(@Param("id") id: number) {
    print(id);
  }
}
"#,
        true,
    ),
    (
        "pipe-on-another-parameter",
        r#"@Controller("jobs")
export class JobsController {
  @Get(":id/:name")
  find(@Param("id", ParseIntPipe) id: number, @Param("name") name: string) {
    print(id + name);
  }
}
"#,
        true,
    ),
    (
        "called-by-another-handler",
        r#"@Controller("jobs")
export class JobsController {
  @Get(":id")
  find(@Param("id", ParseIntPipe) id: number) {
    print(id);
  }

  @Get()
  first(@Query("id") id: any) {
    return this.find(id);
  }
}
"#,
        true,
    ),
    (
        "only-a-default",
        r#"@Controller("jobs")
export class JobsController {
  @Get()
  find(@Query("page", new DefaultValuePipe(1)) page: number) {
    print(page);
  }
}
"#,
        true,
    ),
    (
        "own-pipe",
        r#"@Controller("jobs")
export class JobsController {
  @Get(":id")
  find(@Param("id", LenientPipe) id: number) {
    print(id);
  }
}
"#,
        true,
    ),
    (
        "own-pipes-of-the-method",
        r#"@Controller("jobs")
export class JobsController {
  @Get(":id")
  @UsePipes(new LenientPipe())
  find(@Param("id") id: number) {
    print(id);
  }
}
"#,
        true,
    ),
    (
        "list-of-texts",
        r#"@Controller("jobs")
export class JobsController {
  @Get()
  find(@Query("names", new ParseArrayPipe({ items: String })) names: string[]) {
    print(names[0]);
  }
}
"#,
        true,
    ),
    (
        "list-of-anything",
        r#"@Controller("jobs")
export class JobsController {
  @Get()
  find(@Query("names", ParseArrayPipe) names: string[]) {
    print(names[0]);
  }
}
"#,
        true,
    ),
    (
        "list-with-options-from-elsewhere",
        r#"@Controller("jobs")
export class JobsController {
  @Get()
  find(@Query("names", new ParseArrayPipe({ items: Number, ...globalThis.listOptions })) names: any[]) {
    print(names[0]);
  }
}
"#,
        true,
    ),
    (
        "body-beside-a-pipe",
        r#"@Controller("jobs")
export class JobsController {
  @Get(":id")
  find(@Param("id", ParseIntPipe) id: number, @Body() job: { id: number }) {
    print(job.id);
  }
}
"#,
        true,
    ),
    (
        "header",
        r#"@Controller("jobs")
@UsePipes(ParseIntPipe)
export class JobsController {
  @Get()
  find(@Headers("x-copies") copies: number) {
    print(copies);
  }
}
"#,
        true,
    ),
];

#[test]
fn a_value_a_pipe_has_converted_starts_no_flow() {
    let tree = Tree::new();
    tree.write(
        "print/report-pipe.ts",
        "import { ParseEnumPipe } from \"@nestjs/common\";\n\nexport const reportPipe = new ParseEnumPipe({ Short: \"short\", Long: \"long\" });\n",
    );
    for (name, controller, _) in CASES {
        tree.write(&format!("print/{name}.ts"), &format!("{HEAD}{controller}"));
    }
    let state = State::new();
    let (report, _) = json_scan(tree.path(), &state, &[]);
    let rows = finding_rows(&report);
    let mut wrong: Vec<String> = Vec::new();
    for (name, _, reported) in CASES {
        let path = format!("print/{name}.ts");
        let found = rows.iter().filter(|(_, p, _, _)| *p == path).count();
        if (found > 0) != *reported {
            wrong.push(format!("{name}: {found} findings, reported: {reported}"));
        }
    }
    assert!(wrong.is_empty(), "{wrong:#?}\nfindings: {rows:#?}");
}

/// The controller of every application of [`APPLICATIONS`], which prints a declared number.
const NUMBERED: &str = r#"import { exec } from "node:child_process";
import { Controller, Get, Param } from "@nestjs/common";

@Controller("jobs")
export class JobsController {
  @Get(":id")
  find(@Param("id") id: number) {
    exec("lp -o job=" + id);
  }
}
"#;

/// A module with the controller.
const MODULE: &str = r#"import { Module } from "@nestjs/common";
import { JobsController } from "./jobs.controller";

@Module({ controllers: [JobsController] })
export class AppModule {}
"#;

/// One application: its folder, its files (the controller and the module are the ones above where
/// it brings none), and whether its controller is reported.
type Application = (&'static str, &'static [(&'static str, &'static str)], bool);

const APPLICATIONS: &[Application] = &[
    (
        "converting",
        &[(
            "main.ts",
            r#"import { ValidationPipe } from "@nestjs/common";
import { NestFactory } from "@nestjs/core";
import { AppModule } from "./app.module";

async function bootstrap() {
  const app = await NestFactory.create(AppModule);
  app.useGlobalPipes(new ValidationPipe({ whitelist: true, transform: true }));
  await app.listen(3000);
}
bootstrap();
"#,
        )],
        false,
    ),
    (
        "converting-in-a-helper",
        &[
            (
                "main.ts",
                r#"import { NestFactory } from "@nestjs/core";
import { NestExpressApplication } from "@nestjs/platform-express";
import { AppModule } from "./app.module";
import { configure } from "./configure";

async function bootstrap() {
  const app = await NestFactory.create<NestExpressApplication>(AppModule);
  configure(app);
  await app.listen(3000);
}
bootstrap();
"#,
            ),
            (
                "configure.ts",
                r#"import { INestApplication, ValidationPipe } from "@nestjs/common";

const options = { transform: true };

export function configure(app: INestApplication) {
  app.useGlobalPipes(new ValidationPipe(options));
}
"#,
            ),
        ],
        false,
    ),
    (
        "converting-by-a-provider",
        &[
            (
                "main.ts",
                r#"import { NestFactory } from "@nestjs/core";
import { AppModule } from "./app.module";

NestFactory.create(AppModule).then((app) => app.listen(3000));
"#,
            ),
            (
                "app.module.ts",
                r#"import { Module, ValidationPipe } from "@nestjs/common";
import { APP_PIPE } from "@nestjs/core";
import { JobsController } from "./jobs.controller";

@Module({
  controllers: [JobsController],
  providers: [{ provide: APP_PIPE, useValue: new ValidationPipe({ transform: true }) }],
})
export class AppModule {}
"#,
            ),
        ],
        false,
    ),
    (
        "converting-in-the-controller",
        &[(
            "jobs.controller.ts",
            r#"import { exec } from "node:child_process";
import { Controller, Get, Param, Query, UsePipes, ValidationPipe } from "@nestjs/common";

@Controller("jobs")
export class JobsController {
  @Get(":id")
  @UsePipes(new ValidationPipe({ transform: true }))
  find(@Param("id") id: number, @Query("draft") draft?: boolean) {
    exec("lp -o job=" + id + " -o draft=" + draft);
  }

  @Get(":id/pages")
  pages(@Query("page", new ValidationPipe({ transform: true })) page: number) {
    exec("lp -o page=" + page);
  }
}
"#,
        )],
        false,
    ),
    (
        "without-a-pipe",
        &[(
            "main.ts",
            r#"import { NestFactory } from "@nestjs/core";
import { AppModule } from "./app.module";

NestFactory.create(AppModule).then((app) => app.listen(3000));
"#,
        )],
        true,
    ),
    (
        "without-transform",
        &[(
            "main.ts",
            r#"import { ValidationPipe } from "@nestjs/common";
import { NestFactory } from "@nestjs/core";
import { AppModule } from "./app.module";

async function bootstrap() {
  const app = await NestFactory.create(AppModule);
  app.useGlobalPipes(new ValidationPipe({ whitelist: true }));
  await app.listen(3000);
}
bootstrap();
"#,
        )],
        true,
    ),
    (
        "transform-by-setting",
        &[(
            "main.ts",
            r#"import { ValidationPipe } from "@nestjs/common";
import { NestFactory } from "@nestjs/core";
import { AppModule } from "./app.module";

async function bootstrap() {
  const app = await NestFactory.create(AppModule);
  app.useGlobalPipes(new ValidationPipe({ transform: process.env.TRANSFORM === "1" }));
  await app.listen(3000);
}
bootstrap();
"#,
        )],
        true,
    ),
    (
        "text-body-and-union",
        &[
            (
                "main.ts",
                r#"import { ValidationPipe } from "@nestjs/common";
import { NestFactory } from "@nestjs/core";
import { AppModule } from "./app.module";

async function bootstrap() {
  const app = await NestFactory.create(AppModule);
  app.useGlobalPipes(new ValidationPipe({ transform: true }));
  await app.listen(3000);
}
bootstrap();
"#,
            ),
            (
                "jobs.controller.ts",
                r#"import { exec } from "node:child_process";
import { Body, Controller, Get, Param, Post, Query } from "@nestjs/common";

@Controller("jobs")
export class JobsController {
  @Get(":name")
  text(@Param("name") name: string) {
    exec("lp -o job=" + name);
  }

  @Post()
  body(@Body("id") id: number) {
    exec("lp -o job=" + id);
  }

  @Get()
  union(@Query("page") page: number | undefined) {
    exec("lp -o page=" + page);
  }
}
"#,
            ),
        ],
        true,
    ),
    (
        "two-applications",
        &[
            (
                "main.ts",
                r#"import { ValidationPipe } from "@nestjs/common";
import { NestFactory } from "@nestjs/core";
import { AppModule } from "./app.module";

async function bootstrap() {
  const app = await NestFactory.create(AppModule);
  app.useGlobalPipes(new ValidationPipe({ transform: true }));
  await app.listen(3000);
}
bootstrap();
"#,
            ),
            (
                "internal.ts",
                r#"import { NestFactory } from "@nestjs/core";
import { AppModule } from "./app.module";

NestFactory.create(AppModule).then((app) => app.listen(3001));
"#,
            ),
        ],
        true,
    ),
    (
        "converting-beside-conditions",
        &[(
            "main.ts",
            r#"import { ValidationPipe } from "@nestjs/common";
import { NestFactory } from "@nestjs/core";
import { AppModule } from "./app.module";

async function migrate() {}

async function bootstrap() {
  if (process.env.MIGRATE) await migrate();
  const app = await NestFactory.create(AppModule);
  if (process.env.DOCS) {
    app.enableCors();
  }
  if (!process.env.SECRET) throw new Error("no secret");
  app.useGlobalPipes(new ValidationPipe({ transform: true }));
  if (process.env.TRACE) app.enableShutdownHooks();
  await app.listen(3000);
}
bootstrap();
"#,
        )],
        false,
    ),
    (
        "converting-in-one-try",
        &[(
            "main.ts",
            r#"import { ValidationPipe } from "@nestjs/common";
import { NestFactory } from "@nestjs/core";
import { AppModule } from "./app.module";

async function bootstrap() {
  try {
    const app = await NestFactory.create(AppModule);
    app.useGlobalPipes(new ValidationPipe({ transform: true }));
    await app.listen(3000);
  } catch (error) {
    process.exit(1);
  }
}
bootstrap();
"#,
        )],
        false,
    ),
    (
        "converting-by-an-included-module",
        &[
            (
                "main.ts",
                r#"import { NestFactory } from "@nestjs/core";
import { AppModule } from "./app.module";

NestFactory.create(AppModule).then((app) => app.listen(3000));
"#,
            ),
            (
                "pipe.module.ts",
                r#"import { Module, ValidationPipe } from "@nestjs/common";
import { APP_PIPE } from "@nestjs/core";

const converting = { provide: APP_PIPE, useValue: new ValidationPipe({ transform: true }) };

@Module({ providers: [converting] })
export class PipeModule {}
"#,
            ),
            (
                "app.module.ts",
                r#"import { Module } from "@nestjs/common";
import { JobsController } from "./jobs.controller";
import { PipeModule } from "./pipe.module";

@Module({ imports: [PipeModule], controllers: [JobsController] })
export class AppModule {}
"#,
            ),
        ],
        false,
    ),
    (
        "created-by-a-factory",
        &[
            (
                "main.ts",
                r#"import { createApp } from "./create-app";

createApp().then((app) => app.listen(3000));
"#,
            ),
            (
                "create-app.ts",
                r#"import { ValidationPipe } from "@nestjs/common";
import { NestFactory } from "@nestjs/core";
import { AppModule } from "./app.module";

export async function createApp() {
  const app = await NestFactory.create(AppModule);
  app.useGlobalPipes(new ValidationPipe({ transform: true }));
  return app;
}
"#,
            ),
        ],
        false,
    ),
    (
        "named-where-nobody-calls",
        &[
            (
                "main.ts",
                r#"import { ValidationPipe } from "@nestjs/common";
import { NestFactory } from "@nestjs/core";
import { AppModule } from "./app.module";
import { PORT } from "./setup";

async function bootstrap() {
  const app = await NestFactory.create(AppModule);
  await app.listen(PORT);
}
bootstrap();
"#,
            ),
            (
                "setup.ts",
                r#"import { INestApplication, ValidationPipe } from "@nestjs/common";

export const PORT = 3000;

export function setup(app: INestApplication) {
  app.useGlobalPipes(new ValidationPipe({ transform: true }));
}
"#,
            ),
        ],
        true,
    ),
    (
        "named-for-tests-only",
        &[
            (
                "main.ts",
                r#"import { ValidationPipe } from "@nestjs/common";
import { NestFactory } from "@nestjs/core";
import { AppModule } from "./app.module";
import { PORT } from "./setup";

async function bootstrap() {
  const app = await NestFactory.create(AppModule);
  await app.listen(PORT);
}
bootstrap();
"#,
            ),
            (
                "setup.ts",
                r#"import { INestApplication, ValidationPipe } from "@nestjs/common";

export const PORT = 3000;

export function setup(app: INestApplication) {
  app.useGlobalPipes(new ValidationPipe({ transform: true }));
}
"#,
            ),
            (
                "test/app.e2e-spec.ts",
                r#"import { NestFactory } from "@nestjs/core";
import { AppModule } from "../app.module";
import { setup } from "../setup";

describe("jobs", () => {
  it("prints", async () => {
    const app = await NestFactory.create(AppModule);
    setup(app);
    await app.init();
  });
});
"#,
            ),
        ],
        true,
    ),
    (
        "named-on-another-application",
        &[(
            "main.ts",
            r#"import { ValidationPipe } from "@nestjs/common";
import { NestFactory } from "@nestjs/core";
import { AppModule } from "./app.module";

async function bootstrap() {
  const app = await NestFactory.create(AppModule);
  const other = await NestFactory.create(AppModule);
  other.useGlobalPipes(new ValidationPipe({ transform: true }));
  await app.listen(3000);
}
bootstrap();
"#,
        )],
        true,
    ),
    (
        "named-by-a-helper-nobody-awaits",
        &[
            (
                "main.ts",
                r#"import { ValidationPipe } from "@nestjs/common";
import { NestFactory } from "@nestjs/core";
import { AppModule } from "./app.module";
import { setup } from "./setup";

async function bootstrap() {
  const app = await NestFactory.create(AppModule);
  setup(app);
  await app.listen(3000);
}
bootstrap();
"#,
            ),
            (
                "setup.ts",
                r#"import { INestApplication, ValidationPipe } from "@nestjs/common";

export async function setup(app: INestApplication) {
  await import("reflect-metadata");
  app.useGlobalPipes(new ValidationPipe({ transform: true }));
}
"#,
            ),
        ],
        true,
    ),
    (
        "named-under-a-condition",
        &[(
            "main.ts",
            r#"import { ValidationPipe } from "@nestjs/common";
import { NestFactory } from "@nestjs/core";
import { AppModule } from "./app.module";

async function bootstrap() {
  const app = await NestFactory.create(AppModule);
  if (process.env.CHECK) {
    app.useGlobalPipes(new ValidationPipe({ transform: true }));
  }
  await app.listen(3000);
}
bootstrap();
"#,
        )],
        true,
    ),
    (
        "named-after-an-early-start",
        &[(
            "main.ts",
            r#"import { ValidationPipe } from "@nestjs/common";
import { NestFactory } from "@nestjs/core";
import { AppModule } from "./app.module";

async function bootstrap() {
  const app = await NestFactory.create(AppModule);
  if (!process.env.CHECK) {
    await app.listen(3000);
    return;
  }
  app.useGlobalPipes(new ValidationPipe({ transform: true }));
  await app.listen(3000);
}
bootstrap();
"#,
        )],
        true,
    ),
    (
        "named-after-an-early-return",
        &[(
            "main.ts",
            r#"import { ValidationPipe } from "@nestjs/common";
import { NestFactory } from "@nestjs/core";
import { AppModule } from "./app.module";

function start(app: any) {
  setTimeout(() => app.listen(3000), 0);
}

async function bootstrap() {
  const app = await NestFactory.create(AppModule);
  start(app);
  if (!process.env.CHECK) return;
  app.useGlobalPipes(new ValidationPipe({ transform: true }));
}
bootstrap();
"#,
        )],
        true,
    ),
    (
        "named-after-the-start",
        &[(
            "main.ts",
            r#"import { ValidationPipe } from "@nestjs/common";
import { NestFactory } from "@nestjs/core";
import { AppModule } from "./app.module";

async function bootstrap() {
  const app = await NestFactory.create(AppModule);
  await app.listen(3000);
  app.useGlobalPipes(new ValidationPipe({ transform: true }));
}
bootstrap();
"#,
        )],
        true,
    ),
    (
        "named-after-a-start-in-a-helper",
        &[(
            "main.ts",
            r#"import { ValidationPipe } from "@nestjs/common";
import { NestFactory } from "@nestjs/core";
import { AppModule } from "./app.module";

async function start(app: any) {
  await app.listen(3000);
}

async function bootstrap() {
  const app = await NestFactory.create(AppModule);
  await start(app);
  app.useGlobalPipes(new ValidationPipe({ transform: true }));
}
bootstrap();
"#,
        )],
        true,
    ),
    (
        "named-in-a-try-that-may-stop",
        &[(
            "main.ts",
            r#"import { ValidationPipe } from "@nestjs/common";
import { NestFactory } from "@nestjs/core";
import { AppModule } from "./app.module";

async function bootstrap() {
  const app = await NestFactory.create(AppModule);
  try {
    await import("./plugins");
    app.useGlobalPipes(new ValidationPipe({ transform: true }));
  } catch (error) {
    console.error(error);
  }
  await app.listen(3000);
}
bootstrap();
"#,
        )],
        true,
    ),
    (
        "provided-by-a-module-nobody-includes",
        &[
            (
                "main.ts",
                r#"import { ValidationPipe } from "@nestjs/common";
import { NestFactory } from "@nestjs/core";
import { AppModule } from "./app.module";
import { PORT } from "./pipe.module";

async function bootstrap() {
  const app = await NestFactory.create(AppModule);
  await app.listen(PORT);
}
bootstrap();
"#,
            ),
            (
                "pipe.module.ts",
                r#"import { Module, ValidationPipe } from "@nestjs/common";
import { APP_PIPE } from "@nestjs/core";

const converting = { provide: APP_PIPE, useValue: new ValidationPipe({ transform: true }) };

@Module({ providers: [converting] })
export class PipeModule {}

export const PORT = 3000;
"#,
            ),
        ],
        true,
    ),
    (
        "provided-by-an-object-nobody-lists",
        &[
            (
                "main.ts",
                r#"import { ValidationPipe } from "@nestjs/common";
import { NestFactory } from "@nestjs/core";
import { AppModule } from "./app.module";
import { PORT } from "./providers";

async function bootstrap() {
  const app = await NestFactory.create(AppModule);
  await app.listen(PORT);
}
bootstrap();
"#,
            ),
            (
                "providers.ts",
                r#"import { ValidationPipe } from "@nestjs/common";
import { APP_PIPE } from "@nestjs/core";

export const PORT = 3000;
export const converting = { provide: APP_PIPE, useValue: new ValidationPipe({ transform: true }) };
"#,
            ),
        ],
        true,
    ),
    (
        "created-again-by-a-library",
        &[
            (
                "main.ts",
                r#"import { ValidationPipe } from "@nestjs/common";
import { NestFactory } from "@nestjs/core";
import { AppModule } from "./app.module";

async function bootstrap() {
  const app = await NestFactory.create(AppModule);
  app.useGlobalPipes(new ValidationPipe({ transform: true }));
  await app.listen(3000);
}
bootstrap();
"#,
            ),
            (
                "handler.ts",
                r#"import { createHandler } from "function-adapter";
import { AppModule } from "./app.module";

export const handler = createHandler(AppModule);
"#,
            ),
        ],
        true,
    ),
    (
        "created-again-by-a-library-from-settings",
        &[
            (
                "main.ts",
                r#"import { ValidationPipe } from "@nestjs/common";
import { NestFactory } from "@nestjs/core";
import { AppModule } from "./app.module";

async function bootstrap() {
  const app = await NestFactory.create(AppModule);
  app.useGlobalPipes(new ValidationPipe({ transform: true }));
  await app.listen(3000);
}
bootstrap();
"#,
            ),
            (
                "handler.ts",
                r#"import { createHandler } from "function-adapter";
import { AppModule } from "./app.module";

export const handler = createHandler({ modules: [AppModule] });
"#,
            ),
        ],
        true,
    ),
    (
        "created-again-by-a-library-in-a-helper",
        &[
            (
                "main.ts",
                r#"import { ValidationPipe } from "@nestjs/common";
import { NestFactory } from "@nestjs/core";
import { AppModule } from "./app.module";

async function bootstrap() {
  const app = await NestFactory.create(AppModule);
  app.useGlobalPipes(new ValidationPipe({ transform: true }));
  await app.listen(3000);
}
bootstrap();
"#,
            ),
            (
                "handler.ts",
                r#"import { AppModule } from "./app.module";
import { start } from "./start";

export const handler = start(AppModule);
"#,
            ),
            (
                "start.ts",
                r#"import { createHandler } from "function-adapter";

export function start(module: any) {
  return createHandler(module);
}
"#,
            ),
        ],
        true,
    ),
    (
        "created-again-by-a-library-that-asks-for-the-class",
        &[
            (
                "main.ts",
                r#"import { ValidationPipe } from "@nestjs/common";
import { NestFactory } from "@nestjs/core";
import { AppModule } from "./app.module";

async function bootstrap() {
  const app = await NestFactory.create(AppModule);
  app.useGlobalPipes(new ValidationPipe({ transform: true }));
  await app.listen(3000);
}
bootstrap();
"#,
            ),
            (
                "handler.ts",
                r#"import { createHandler } from "function-adapter";
import { AppModule } from "./app.module";

export const handler = createHandler(() => AppModule);
"#,
            ),
        ],
        true,
    ),
    (
        "created-again-by-a-library-from-settings-filled-later",
        &[
            (
                "main.ts",
                r#"import { ValidationPipe } from "@nestjs/common";
import { NestFactory } from "@nestjs/core";
import { AppModule } from "./app.module";

async function bootstrap() {
  const app = await NestFactory.create(AppModule);
  app.useGlobalPipes(new ValidationPipe({ transform: true }));
  await app.listen(3000);
}
bootstrap();
"#,
            ),
            (
                "handler.ts",
                r#"import { createHandler } from "function-adapter";
import { AppModule } from "./app.module";

const settings: any = { path: "/" };
settings.module = AppModule;

export const handler = createHandler(settings);
"#,
            ),
        ],
        true,
    ),
    (
        "created-again-by-a-library-from-a-list-filled-later",
        &[
            (
                "main.ts",
                r#"import { ValidationPipe } from "@nestjs/common";
import { NestFactory } from "@nestjs/core";
import { AppModule } from "./app.module";

async function bootstrap() {
  const app = await NestFactory.create(AppModule);
  app.useGlobalPipes(new ValidationPipe({ transform: true }));
  await app.listen(3000);
}
bootstrap();
"#,
            ),
            (
                "handler.ts",
                r#"import { createHandler } from "function-adapter";
import { AppModule } from "./app.module";

const modules: any[] = [];
modules.push(AppModule);

export const handler = createHandler(...modules);
"#,
            ),
        ],
        true,
    ),
    (
        "read-again-by-a-command",
        &[
            (
                "main.ts",
                r#"import { INestApplication, ValidationPipe } from "@nestjs/common";
import { NestFactory } from "@nestjs/core";
import { SwaggerModule } from "@nestjs/swagger";
import { describe } from "service-pages";
import { AppModule } from "./app.module";

function document(app: INestApplication) {
  SwaggerModule.createDocument(app, {} as any, { include: [AppModule] });
  describe(app, { of: [AppModule] });
}

async function bootstrap() {
  const app = await NestFactory.create(AppModule);
  app.useGlobalPipes(new ValidationPipe({ transform: true }));
  document(app);
  await app.listen(3000);
}
bootstrap();
"#,
            ),
            (
                "command.ts",
                r#"import { NestFactory } from "@nestjs/core";
import { AppModule } from "./app.module";

NestFactory.createApplicationContext(AppModule).then((context) => context.close());
"#,
            ),
        ],
        false,
    ),
    (
        "with-modules-a-library-builds",
        &[
            (
                "main.ts",
                r#"import { ValidationPipe } from "@nestjs/common";
import { NestFactory } from "@nestjs/core";
import { AppModule } from "./app.module";

async function bootstrap() {
  const app = await NestFactory.create(AppModule);
  app.useGlobalPipes(new ValidationPipe({ transform: true }));
  await app.listen(3000);
}
bootstrap();
"#,
            ),
            (
                "app.module.ts",
                r#"import { Module } from "@nestjs/common";
import { StoreModule } from "store-module";
import { JobsController } from "./jobs.controller";
import { SettingsModule, SharedModule } from "./shared.module";

@Module({
  controllers: [JobsController],
  imports: [StoreModule.forRootAsync({ imports: [SettingsModule] }), SharedModule.forRoot()],
})
export class AppModule {}
"#,
            ),
            (
                "shared.module.ts",
                r#"import { Module } from "@nestjs/common";
import { StoreModule } from "store-module";

@Module({})
export class SettingsModule {}

const files = StoreModule.forRootAsync({ imports: [SettingsModule] });

@Module({})
export class SharedModule {
  static forRoot() {
    return { module: SharedModule, imports: [files] };
  }
}
"#,
            ),
        ],
        false,
    ),
    (
        "options-filled-from-elsewhere",
        &[
            (
                "main.ts",
                r#"import { ValidationPipe } from "@nestjs/common";
import { NestFactory } from "@nestjs/core";
import { AppModule } from "./app.module";
import { more } from "./more";

const options: any = { transform: true };
Object.assign(options, more);

async function bootstrap() {
  const app = await NestFactory.create(AppModule);
  app.useGlobalPipes(new ValidationPipe(options));
  await app.listen(3000);
}
bootstrap();
"#,
            ),
            (
                "more.ts",
                r#"export const more = { transform: false };
"#,
            ),
        ],
        true,
    ),
    (
        "options-stored-under-computed-names",
        &[(
            "main.ts",
            r#"import { ValidationPipe } from "@nestjs/common";
import { NestFactory } from "@nestjs/core";
import { AppModule } from "./app.module";

const options: any = { transform: true };
for (const name of Object.keys(process.env)) options[name] = process.env[name];

async function bootstrap() {
  const app = await NestFactory.create(AppModule);
  app.useGlobalPipes(new ValidationPipe(options));
  await app.listen(3000);
}
bootstrap();
"#,
        )],
        true,
    ),
    (
        "options-of-a-configuration-filled-from-elsewhere",
        &[(
            "main.ts",
            r#"import { ValidationPipe } from "@nestjs/common";
import { NestFactory } from "@nestjs/core";
import { AppModule } from "./app.module";
import { adjust } from "adjust-settings";

const options = { transform: true };
adjust({ pipe: options });

async function bootstrap() {
  const app = await NestFactory.create(AppModule);
  app.useGlobalPipes(new ValidationPipe(options));
  await app.listen(3000);
}
bootstrap();
"#,
        )],
        true,
    ),
    (
        "options-of-two-pipes",
        &[
            (
                "main.ts",
                r#"import { ValidationPipe } from "@nestjs/common";
import { NestFactory } from "@nestjs/core";
import { AppModule } from "./app.module";

const options: any = { transform: true };
export const another = new ValidationPipe(options);

async function bootstrap() {
  const app = await NestFactory.create(AppModule);
  app.useGlobalPipes(new ValidationPipe(options));
  await app.listen(3000);
}
bootstrap();
"#,
            ),
            (
                "main.spec.ts",
                r#"import { adjust } from "adjust-settings";
import { another } from "./main";

adjust(another);
"#,
            ),
        ],
        false,
    ),
];

#[test]
fn a_declared_type_counts_where_a_pipe_converts_to_it() {
    let tree = Tree::new();
    for (folder, files, _) in APPLICATIONS {
        for (name, text) in [("jobs.controller.ts", NUMBERED), ("app.module.ts", MODULE)] {
            if !files.iter().any(|(own, _)| *own == name) {
                tree.write(&format!("{folder}/{name}"), text);
            }
        }
        for (name, text) in *files {
            tree.write(&format!("{folder}/{name}"), text);
        }
    }
    let state = State::new();
    let (report, _) = json_scan(tree.path(), &state, &[]);
    let rows = finding_rows(&report);
    let mut wrong: Vec<String> = Vec::new();
    for (folder, files, reported) in APPLICATIONS {
        let path = format!("{folder}/jobs.controller.ts");
        let found = rows.iter().filter(|(_, p, _, _)| *p == path).count();
        // Every handler of a controller that is reported is.
        let own = files.iter().find(|(name, _)| *name == "jobs.controller.ts");
        let sinks = own.map_or(1, |(_, text)| text.matches("exec(\"").count());
        let expected = if *reported { sinks } else { 0 };
        if found != expected {
            wrong.push(format!("{folder}: {found} findings, expected {expected}"));
        }
    }
    assert!(wrong.is_empty(), "{wrong:#?}\nfindings: {rows:#?}");
}

#[test]
fn an_application_of_unknown_code_may_serve_any_controller() {
    let main = |of: &str, pipe: &str| {
        format!(
            "import {{ ValidationPipe }} from \"@nestjs/common\";\nimport {{ NestFactory }} from \"@nestjs/core\";\n{of}\nasync function bootstrap() {{\n  const app = await NestFactory.create(AppModule);\n{pipe}  await app.listen(3000);\n}}\nbootstrap();\n"
        )
    };
    let known = "import { AppModule } from \"./app.module\";\n";
    let pipe = "  app.useGlobalPipes(new ValidationPipe({ transform: true }));\n";
    let findings = |second: Option<&str>| {
        let tree = Tree::new();
        tree.write("jobs.controller.ts", NUMBERED);
        tree.write("app.module.ts", MODULE);
        tree.write("main.ts", &main(known, pipe));
        if let Some(pipe) = second {
            let loaded = "const { AppModule } = await import(process.env.APP_MODULE);\n";
            tree.write("internal.ts", &main(loaded, pipe));
        }
        let state = State::new();
        let (report, _) = json_scan(tree.path(), &state, &[]);
        finding_rows(&report).len()
    };
    assert_eq!(findings(None), 0);
    assert_eq!(findings(Some(pipe)), 0);
    assert_eq!(findings(Some("")), 1);
}

/// Several applications that one function starts, each scanned on its own: whether the
/// controller of the one that names no pipe itself is reported.
type Shared = (&'static str, &'static [(&'static str, &'static str)], bool);

const SHARED_STARTS: &[Shared] = &[
    (
        "provided for one",
        &[
            (
                "libs/start.ts",
                r#"import { ValidationPipe } from "@nestjs/common";
import { NestFactory } from "@nestjs/core";

export async function start(module: any, port: number) {
  const app = await NestFactory.create(module);
  await app.listen(port);
}
"#,
            ),
            (
                "admin/main.ts",
                r#"import { Module, ValidationPipe } from "@nestjs/common";
import { APP_PIPE } from "@nestjs/core";
import { start } from "../libs/start";

@Module({ providers: [{ provide: APP_PIPE, useValue: new ValidationPipe({ transform: true }) }] })
class AdminModule {}

start(AdminModule, 3001);
"#,
            ),
            (
                "api/main.ts",
                r#"import { start } from "../libs/start";
import { AppModule } from "./app.module";

start(AppModule, 3000);
"#,
            ),
        ],
        true,
    ),
    (
        "named by a function one hands in",
        &[
            (
                "libs/start.ts",
                r#"import { ValidationPipe } from "@nestjs/common";
import { NestFactory } from "@nestjs/core";

export async function start(module: any, port: number, setup?: (app: any) => void) {
  const app = await NestFactory.create(module);
  setup?.(app);
  await app.listen(port);
}
"#,
            ),
            (
                "admin/main.ts",
                r#"import { Module, ValidationPipe } from "@nestjs/common";
import { APP_PIPE } from "@nestjs/core";
import { start } from "../libs/start";

@Module({})
class AdminModule {}

start(AdminModule, 3001, (app) => app.useGlobalPipes(new ValidationPipe({ transform: true })));
"#,
            ),
            (
                "api/main.ts",
                r#"import { start } from "../libs/start";
import { AppModule } from "./app.module";

start(AppModule, 3000);
"#,
            ),
        ],
        true,
    ),
    (
        "named for all",
        &[
            (
                "libs/start.ts",
                r#"import { ValidationPipe } from "@nestjs/common";
import { NestFactory } from "@nestjs/core";

export async function start(module: any, port: number) {
  const app = await NestFactory.create(module);
  app.useGlobalPipes(new ValidationPipe({ transform: true }));
  await app.listen(port);
}
"#,
            ),
            (
                "admin/main.ts",
                r#"import { Module, ValidationPipe } from "@nestjs/common";
import { APP_PIPE } from "@nestjs/core";
import { start } from "../libs/start";

@Module({})
class AdminModule {}

start(AdminModule, 3001);
"#,
            ),
            (
                "api/main.ts",
                r#"import { start } from "../libs/start";
import { AppModule } from "./app.module";

start(AppModule, 3000);
"#,
            ),
        ],
        false,
    ),
];

#[test]
fn one_start_function_starts_several_applications() {
    for (name, files, reported) in SHARED_STARTS {
        let tree = Tree::new();
        tree.write("api/jobs.controller.ts", NUMBERED);
        tree.write("api/app.module.ts", MODULE);
        for (path, text) in *files {
            tree.write(path, text);
        }
        let state = State::new();
        let (report, _) = json_scan(tree.path(), &state, &[]);
        let rows = finding_rows(&report);
        assert_eq!(rows.len(), usize::from(*reported), "{name}: {rows:#?}");
    }
}

/// One application whose service prints a field of the object its controller gets.
struct Fields {
    /// Its folder, and what it shows.
    name: &'static str,
    /// The global pipe, or nothing.
    pipe: &'static str,
    /// The decorators and the declaration of the field, in the class of the object.
    field: &'static str,
    /// The parameter of the handler, and what it does before it calls the service.
    parameter: &'static str,
    before: &'static str,
    /// How the controller imports the class.
    import: &'static str,
    reported: bool,
}

/// A checked number, for the cases to change one thing of.
const CHECKED: Fields = Fields {
    name: "checked",
    pipe: "new ValidationPipe({ whitelist: true, transform: true })",
    field: "@IsInt()\n  @Min(1)\n  pages: number;",
    parameter: "@Body() dto: ReportDto",
    before: "",
    import: "import { ReportDto } from \"./report.dto\";",
    reported: false,
};

const FIELDS: &[Fields] = &[
    CHECKED,
    Fields {
        name: "checked-as-sent",
        pipe: "new ValidationPipe({ whitelist: true })",
        ..CHECKED
    },
    Fields {
        name: "checked-choices",
        field: "@IsOptional()\n  @ApiProperty()\n  @IsIn([\"a4\", \"a5\"])\n  pages?: string;",
        ..CHECKED
    },
    Fields {
        name: "checked-elements",
        field: "@IsUUID(\"4\", { each: true })\n  pages: string[];",
        ..CHECKED
    },
    Fields {
        name: "checked-after-a-conversion",
        field: "@Type(() => Number)\n  @IsInt()\n  pages: number;",
        ..CHECKED
    },
    Fields {
        name: "checked-query",
        parameter: "@Query() dto: ReportDto",
        ..CHECKED
    },
    Fields {
        name: "checked-with-a-default",
        field: "@IsInt()\n  pages: number = 1;",
        ..CHECKED
    },
    Fields {
        name: "checked-in-the-base-class",
        field: "@IsInt()\n  pages: number;\n}\n\nexport class LongReportDto extends ReportDto {\n  @IsInt()\n  chapters: number;",
        parameter: "@Body() dto: LongReportDto",
        import: "import { LongReportDto } from \"./report.dto\";",
        ..CHECKED
    },
    Fields {
        name: "read-by-a-pattern",
        before: "const { pages } = dto;\n    exec(\"lp -o copies=\" + pages);",
        ..CHECKED
    },
    Fields {
        name: "checked-again-as-a-text",
        field: "@IsInt()\n  pages: any;\n}\n\nexport class LongReportDto extends ReportDto {\n  @IsString()\n  pages: any;",
        parameter: "@Body() dto: LongReportDto",
        import: "import { LongReportDto } from \"./report.dto\";",
        reported: true,
        ..CHECKED
    },
    Fields {
        name: "no-pipe",
        pipe: "",
        reported: true,
        ..CHECKED
    },
    Fields {
        name: "pipe-of-another-group",
        pipe: "new ValidationPipe({ transform: true, groups: [\"admin\"] })",
        reported: true,
        ..CHECKED
    },
    Fields {
        name: "beside-an-own-pipe",
        pipe: "new ValidationPipe({ transform: true }), new LenientPipe()",
        reported: true,
        ..CHECKED
    },
    Fields {
        name: "options-from-elsewhere",
        pipe: "new ValidationPipe(globalThis.pipeOptions)",
        reported: true,
        ..CHECKED
    },
    Fields {
        name: "no-decorator",
        field: "pages: number;",
        reported: true,
        ..CHECKED
    },
    Fields {
        name: "text",
        field: "@IsString()\n  @MaxLength(20)\n  pages: string;",
        reported: true,
        ..CHECKED
    },
    Fields {
        name: "conditional",
        field: "@ValidateIf((dto) => dto.strict)\n  @IsInt()\n  pages: number;",
        reported: true,
        ..CHECKED
    },
    Fields {
        name: "conditional-by-option",
        field: "@IsInt({ validateIf: (dto) => dto.strict })\n  pages: number;",
        reported: true,
        ..CHECKED
    },
    Fields {
        name: "own-decorator",
        field: "@Lenient()\n  @IsInt()\n  pages: number;",
        reported: true,
        ..CHECKED
    },
    Fields {
        name: "own-decorator-without-a-call",
        field: "@lenient\n  @IsInt()\n  pages: number;",
        reported: true,
        ..CHECKED
    },
    Fields {
        name: "checked-choices-of-a-name",
        field: "@IsIn(sizes)\n  pages: string;",
        ..CHECKED
    },
    Fields {
        name: "converted-but-as-sent",
        pipe: "new ValidationPipe({ whitelist: true })",
        field: "@Transform(() => 1)\n  @IsInt()\n  pages: number;",
        reported: true,
        ..CHECKED
    },
    Fields {
        name: "class-imported-as-a-type",
        import: "import type { ReportDto } from \"./report.dto\";",
        reported: true,
        ..CHECKED
    },
    Fields {
        name: "name-imported-as-a-type",
        import: "import { type ReportDto } from \"./report.dto\";",
        reported: true,
        ..CHECKED
    },
    Fields {
        name: "part-of-the-class",
        parameter: "@Body() dto: Partial<ReportDto>",
        reported: true,
        ..CHECKED
    },
    Fields {
        name: "own-pipe",
        parameter: "@Body(new LenientPipe()) dto: ReportDto",
        reported: true,
        ..CHECKED
    },
    Fields {
        name: "converted-and-sent-by-the-last-pipe",
        field: "@Transform(() => 1)\n  @IsInt()\n  pages: number;",
        parameter: "@Body(new ValidationPipe({ whitelist: true })) dto: ReportDto",
        reported: true,
        ..CHECKED
    },
    Fields {
        name: "handler-called-by-another",
        pipe: "",
        parameter: "@Body(new ValidationPipe({ transform: true })) dto: ReportDto",
        before: "return this.again(dto);\n  }\n\n  @Get()\n  again(@Query() dto: ReportDto) {",
        reported: true,
        ..CHECKED
    },
    Fields {
        name: "checked-by-a-pipe-of-its-own",
        pipe: "",
        parameter: "@Body(new ValidationPipe({ transform: true })) dto: ReportDto",
        ..CHECKED
    },
    Fields {
        name: "object-filled-again",
        parameter: "@Body() dto: ReportDto, @Query() query: any",
        before: "Object.assign(dto, query);",
        reported: true,
        ..CHECKED
    },
    Fields {
        name: "field-stored-again",
        parameter: "@Body() dto: ReportDto, @Query(\"pages\") pages: any",
        before: "dto.pages = pages;",
        reported: true,
        ..CHECKED
    },
    Fields {
        name: "object-handed-out-with-a-query",
        parameter: "@Body() dto: ReportDto, @Query() query: any",
        before: "Reflect.set(dto, query.name, query.value);",
        reported: true,
        ..CHECKED
    },
    Fields {
        name: "computed-name-stored-through-another-object",
        parameter: "@Body() dto: ReportDto, @Query() query: any",
        before: "const job = { dto };\n    job.dto[query.name] = query.value;",
        reported: true,
        ..CHECKED
    },
    Fields {
        name: "computed-name-stored",
        parameter: "@Body() dto: ReportDto, @Query() query: any",
        before: "dto[query.name] = query.value;",
        reported: true,
        ..CHECKED
    },
    Fields {
        name: "another-object",
        parameter: "@Body() dto: ReportDto, @Query() query: any",
        before: "if (query.pages) {\n      return this.reports.print(query);\n    }",
        reported: true,
        ..CHECKED
    },
    Fields {
        name: "written-through-a-literal",
        parameter: "@Body() dto: ReportDto, @Query() query: any",
        before: "const job = { dto, by: 1 };\n    Object.assign(job.dto, query);",
        reported: true,
        ..CHECKED
    },
    Fields {
        name: "written-through-a-literal-of-literals",
        parameter: "@Body() dto: ReportDto, @Query() query: any",
        before: "const job = { parts: [{ dto }] };\n    Object.assign(job.parts[0].dto, query);",
        reported: true,
        ..CHECKED
    },
    Fields {
        name: "named-through-a-literal",
        parameter: "@Body() dto: ReportDto, @Query() query: any",
        before: "const job: any = { dto, by: 1 };\n    job.dto.pages = query.pages;",
        reported: true,
        ..CHECKED
    },
    Fields {
        name: "written-through-a-field",
        parameter: "@Body() dto: ReportDto, @Query() query: any",
        before: "this.current = dto;\n    Object.assign(this.current, query);",
        reported: true,
        ..CHECKED
    },
    Fields {
        name: "written-through-a-helper",
        parameter: "@Body() dto: ReportDto, @Query() query: any",
        before: "const same = (value: any) => value;\n    Object.assign(same(dto), query);",
        reported: true,
        ..CHECKED
    },
    Fields {
        name: "named-through-a-helper",
        parameter: "@Body() dto: ReportDto, @Query() query: any",
        before: "const same = (value: any) => value;\n    same(dto).pages = query.pages;",
        reported: true,
        ..CHECKED
    },
    Fields {
        name: "computed-through-a-helper",
        parameter: "@Body() dto: ReportDto, @Query() query: any",
        before: "const same = (value: any) => value;\n    same(dto)[query.name] = query.value;",
        reported: true,
        ..CHECKED
    },
    Fields {
        name: "filled-by-a-helper",
        parameter: "@Body() dto: ReportDto, @Query() query: any",
        before: "const fill = (o: any) => Object.assign(o.target, o.source);\n    fill({ target: dto, source: query });",
        reported: true,
        ..CHECKED
    },
    Fields {
        name: "filled-by-a-helper-that-takes-names",
        parameter: "@Body() dto: ReportDto, @Query() query: any",
        before: "const fill = ({ target, source }: any) => Object.assign(target, source);\n    fill({ target: dto, source: query });",
        reported: true,
        ..CHECKED
    },
    Fields {
        name: "filled-by-a-helper-that-takes-any-number",
        parameter: "@Body() dto: ReportDto, @Query() query: any",
        before: "const fill = (...all: any[]) => Object.assign(all[0], all[1]);\n    fill(dto, query);",
        reported: true,
        ..CHECKED
    },
    Fields {
        name: "named-through-a-map",
        parameter: "@Body() dto: ReportDto, @Query() query: any",
        before: "const jobs = new Map<string, any>();\n    jobs.set(\"a\", dto);\n    jobs.get(\"a\").pages = query.pages;",
        reported: true,
        ..CHECKED
    },
    Fields {
        name: "computed-through-a-map",
        parameter: "@Body() dto: ReportDto, @Query() query: any",
        before: "const jobs = new Map<string, any>();\n    jobs.set(\"a\", dto);\n    jobs.get(\"a\")[query.name] = query.value;",
        reported: true,
        ..CHECKED
    },
    Fields {
        name: "written-through-a-list",
        parameter: "@Body() dto: ReportDto, @Query() query: any",
        before: "const jobs: any[] = [];\n    jobs.push(dto);\n    for (const job of jobs) Object.assign(job, query);",
        reported: true,
        ..CHECKED
    },
    Fields {
        name: "written-in-a-callback",
        parameter: "@Body() dto: ReportDto, @Query() query: any",
        before: "[dto].forEach((job) => Object.assign(job, query));",
        reported: true,
        ..CHECKED
    },
    Fields {
        name: "handed-out-inside-a-literal",
        parameter: "@Body() dto: ReportDto, @Query() query: any",
        before: "merge({ dto }, query);",
        reported: true,
        ..CHECKED
    },
    Fields {
        name: "filled-by-its-own-method",
        field: "@IsInt()\n  pages: number;\n\n  apply(values: any) {\n    Object.assign(this, values);\n  }",
        parameter: "@Body() dto: ReportDto, @Query() query: any",
        before: "dto.apply(query);",
        reported: true,
        ..CHECKED
    },
    Fields {
        name: "list-of-a-field-filled",
        field: "@IsInt({ each: true })\n  pages: number[];",
        parameter: "@Body() dto: ReportDto, @Query() query: any",
        before: "(dto.pages as any).push(query.page);",
        reported: true,
        ..CHECKED
    },
    Fields {
        name: "list-of-a-field-filled-by-a-helper",
        field: "@IsInt({ each: true })\n  pages: number[];",
        parameter: "@Body() dto: ReportDto, @Query() query: any",
        before: "const add = (list: any, page: any) => list.push(page);\n    add(dto.pages, query.page);",
        reported: true,
        ..CHECKED
    },
    Fields {
        name: "list-of-a-field-filled-through-a-literal",
        field: "@IsInt({ each: true })\n  pages: number[];",
        parameter: "@Body() dto: ReportDto, @Query() query: any",
        before: "const all: any = { pages: dto.pages };\n    all.pages.push(query.page);",
        reported: true,
        ..CHECKED
    },
    Fields {
        name: "list-of-a-field-filled-through-a-map",
        field: "@IsInt({ each: true })\n  pages: number[];",
        parameter: "@Body() dto: ReportDto, @Query() query: any",
        before: "const lists = new Map<string, any>();\n    lists.set(\"pages\", dto.pages);\n    lists.get(\"pages\").push(query.page);",
        reported: true,
        ..CHECKED
    },
    Fields {
        name: "copy-of-a-list-filled",
        field: "@IsInt({ each: true })\n  pages: number[];",
        parameter: "@Body() dto: ReportDto, @Query() query: any",
        before: "const all: any = [...dto.pages];\n    all.push(query.page);\n    this.current = all;",
        ..CHECKED
    },
    Fields {
        name: "number-of-a-field-beside-a-query",
        parameter: "@Body() dto: ReportDto, @Query() query: any",
        before: "this.current.store(dto.pages, query.page);",
        ..CHECKED
    },
    Fields {
        name: "copy-filled",
        parameter: "@Body() dto: ReportDto, @Query() query: any",
        before: "const copy = { ...dto };\n    Object.assign(copy, query);\n    this.current = copy;",
        ..CHECKED
    },
    Fields {
        name: "copied-into-another-object",
        parameter: "@Body() dto: ReportDto, @Query() query: any",
        before: "const job = Object.assign(new Job(), dto);\n    Object.assign(job, { by: query.name });\n    this.current = job;",
        ..CHECKED
    },
    Fields {
        name: "beside-a-query-in-a-list",
        parameter: "@Body() dto: ReportDto, @Query() query: any",
        before: "const jobs: any[] = [];\n    jobs.push(dto);\n    jobs.push(query);\n    this.current = jobs;",
        ..CHECKED
    },
    Fields {
        name: "beside-a-query-in-a-literal",
        parameter: "@Body() dto: ReportDto, @Query() query: any",
        before: "this.queue.add({ dto, by: query.name });",
        ..CHECKED
    },
    Fields {
        name: "another-field-named",
        parameter: "@Body() dto: ReportDto, @Query() query: any",
        before: "const job: any = { dto };\n    job.dto.owner = query.owner;",
        ..CHECKED
    },
    Fields {
        name: "text-written-through-a-literal",
        parameter: "@Body() dto: ReportDto, @Query() query: any",
        before: "const job = { dto, by: 1 };\n    Object.assign(job.dto, { by: \"a\" });",
        ..CHECKED
    },
    Fields {
        name: "written-through-a-map-in-a-field",
        parameter: "@Body() dto: ReportDto, @Query() query: any",
        before: "this.jobs.set(\"a\", dto);\n    this.change(query);\n    return this.reports.print(dto);\n  }\n\n  private jobs = new Map<string, any>();\n\n  change(query: any) {\n    Object.assign(this.jobs.get(\"a\"), query);\n    const dto: any = {};",
        reported: true,
        ..CHECKED
    },
    Fields {
        name: "named-through-a-list-in-a-field",
        parameter: "@Body() dto: ReportDto, @Query() query: any",
        before: "this.jobs.push(dto);\n    this.change(query);\n    return this.reports.print(dto);\n  }\n\n  private jobs: any[] = [];\n\n  change(query: any) {\n    for (const job of this.jobs) job.pages = query.pages;\n    const dto: any = {};",
        reported: true,
        ..CHECKED
    },
    Fields {
        name: "written-through-a-dictionary-in-a-field",
        parameter: "@Body() dto: ReportDto, @Query() query: any",
        before: "this.jobs[dto.title] = dto;\n    this.change(query);\n    return this.reports.print(dto);\n  }\n\n  private jobs: any = {};\n\n  change(query: any) {\n    Object.assign(this.jobs[query.id], query);\n    const dto: any = {};",
        reported: true,
        ..CHECKED
    },
    Fields {
        name: "written-through-a-map-filled-in-a-callback",
        parameter: "@Body() dto: ReportDto, @Query() query: any",
        before: "const jobs = new Map<string, any>();\n    [\"a\", \"b\"].forEach((name) => jobs.set(name, dto));\n    Object.assign(jobs.get(\"a\"), query);",
        reported: true,
        ..CHECKED
    },
    Fields {
        name: "written-through-a-map-of-a-helper",
        parameter: "@Body() dto: ReportDto, @Query() query: any",
        before: "const make = () => new Map<string, any>();\n    const jobs = make();\n    jobs.set(\"a\", dto);\n    Object.assign(jobs.get(\"a\"), query);",
        reported: true,
        ..CHECKED
    },
    Fields {
        name: "written-by-a-bound-function",
        parameter: "@Body() dto: ReportDto, @Query() query: any",
        before: "const fill = (target: any, source: any) => Object.assign(target, source);\n    const change = fill.bind(null, dto);\n    change(query);",
        reported: true,
        ..CHECKED
    },
    Fields {
        name: "written-by-an-applied-function",
        parameter: "@Body() dto: ReportDto, @Query() query: any",
        before: "const fill = (target: any, source: any) => Object.assign(target, source);\n    fill.apply(null, [dto, query]);",
        reported: true,
        ..CHECKED
    },
    Fields {
        name: "written-through-a-getter",
        parameter: "@Body() dto: ReportDto, @Query() query: any",
        before: "const job = new Job(dto);\n    Object.assign(job.item, query);",
        reported: true,
        ..CHECKED
    },
    Fields {
        name: "written-by-a-setter",
        parameter: "@Body() dto: ReportDto, @Query() query: any",
        before: "const job = new Job(dto);\n    job.values = query;",
        reported: true,
        ..CHECKED
    },
    Fields {
        name: "written-through-a-generator",
        parameter: "@Body() dto: ReportDto, @Query() query: any",
        before: "for (const job of each(dto)) Object.assign(job, query);",
        reported: true,
        ..CHECKED
    },
    Fields {
        name: "written-through-another-map",
        parameter: "@Body() dto: ReportDto, @Query() query: any",
        before: "this.jobs.set(\"a\", dto);\n    this.change(query);\n    return this.reports.print(dto);\n  }\n\n  private jobs = new Map<string, any>();\n  private names = new Map<string, any>();\n\n  change(query: any) {\n    this.names.set(\"a\", {});\n    Object.assign(this.names.get(\"a\"), query);\n    const dto: any = {};",
        ..CHECKED
    },
    Fields {
        name: "name-beside-the-object-handed-out",
        parameter: "@Body() dto: ReportDto, @Query() query: any",
        before: "const count = (name: string) => this.queue.count(name, query.name);\n    for (const job of [{ dto, name: \"a\" }]) count(job.name);",
        ..CHECKED
    },
    Fields {
        name: "text-beside-the-object-handed-out",
        parameter: "@Body() dto: ReportDto, @Query() query: any",
        before: "for (const job of [{ dto, name: \"a\" }]) this.queue.count(job.name.trim(), query.name);",
        ..CHECKED
    },
    Fields {
        name: "beside-a-stored-object",
        parameter: "@Body() dto: ReportDto, @Query() query: any",
        before: "const report = await this.stored.findOne(query.id);\n    Object.assign(report, dto);\n    await this.stored.save(report);",
        ..CHECKED
    },
    Fields {
        name: "stored-by-one-and-changed-by-another",
        parameter: "@Body() dto: ReportDto, @Query() query: any",
        before: "await this.stored.save(dto);\n    this.change(query);\n    return this.reports.print(dto);\n  }\n\n  name = \"\";\n\n  async change(query: any) {\n    const report = await this.stored.findOne(query.id);\n    report.pages = query.pages;\n    await this.stored.save(report);\n    const dto: any = {};",
        ..CHECKED
    },
    Fields {
        name: "class-with-a-decorator-of-the-program",
        field: "@IsInt()\n  pages: number;\n}\n\n@Loose()\nexport class LongReportDto extends ReportDto {\n  @IsInt()\n  chapters: number;",
        parameter: "@Body() dto: LongReportDto",
        import: "import { LongReportDto } from \"./report.dto\";",
        reported: true,
        ..CHECKED
    },
    Fields {
        name: "base-class-with-a-decorator-of-the-program",
        field: "}\n\n@Loose()\nexport class PagesDto {\n  @IsInt()\n  pages: number;\n}\n\nexport class LongReportDto extends PagesDto {\n  @IsInt()\n  chapters: number;",
        parameter: "@Body() dto: LongReportDto",
        import: "import { LongReportDto } from \"./report.dto\";",
        reported: true,
        ..CHECKED
    },
    Fields {
        name: "class-that-leaves-fields-out-and-as-sent",
        pipe: "new ValidationPipe()",
        field: "}\n\n@Exclude()\nexport class LongReportDto {\n  @IsOptional()\n  @IsInt()\n  pages: number;",
        parameter: "@Body() dto: LongReportDto",
        import: "import { LongReportDto } from \"./report.dto\";",
        reported: true,
        ..CHECKED
    },
    Fields {
        name: "class-that-leaves-fields-out",
        field: "}\n\n@Exclude()\nexport class LongReportDto {\n  @Expose()\n  @IsInt()\n  pages: number;",
        parameter: "@Body() dto: LongReportDto",
        import: "import { LongReportDto } from \"./report.dto\";",
        ..CHECKED
    },
    Fields {
        name: "class-with-a-known-decorator",
        field: "}\n\n@ApiExtraModels(ReportDto)\nexport class LongReportDto {\n  @IsInt()\n  pages: number;",
        parameter: "@Body() dto: LongReportDto",
        import: "import { LongReportDto } from \"./report.dto\";",
        ..CHECKED
    },
    Fields {
        name: "class-re-exported-as-a-type",
        import: "import { ReportDto } from \"./types\";",
        reported: true,
        ..CHECKED
    },
    Fields {
        name: "class-re-exported-under-types",
        import: "import { ReportDto } from \"./named\";",
        reported: true,
        ..CHECKED
    },
    Fields {
        name: "class-re-exported",
        import: "import { ReportDto } from \"./all\";",
        ..CHECKED
    },
    Fields {
        name: "list-of-a-field-filled-by-a-helper-that-takes-numbers",
        field: "@IsInt({ each: true })\n  pages: number[];",
        parameter: "@Body() dto: ReportDto, @Query() query: any",
        before: "const add = (list: number[], page: any) => list.push(page);\n    add(dto.pages, query.page);",
        reported: true,
        ..CHECKED
    },
    Fields {
        name: "list-of-a-field-filled-by-a-helper-that-takes-texts",
        field: "@IsInt({ each: true })\n  pages: number[];",
        parameter: "@Body() dto: ReportDto, @Query() query: any",
        before: "const add = (list: string[] | undefined, page: string) => list?.push(page);\n    add(dto.pages as any, query.page);",
        reported: true,
        ..CHECKED
    },
    Fields {
        name: "place-of-a-list-of-a-field-stored-by-a-helper",
        field: "@IsInt({ each: true })\n  pages: number[];",
        parameter: "@Body() dto: ReportDto, @Query() query: any",
        before: "const add = (list: number[], page: any) => {\n      list[0] = page;\n    };\n    add(dto.pages, query.page);",
        reported: true,
        ..CHECKED
    },
    Fields {
        name: "list-of-a-field-given-back-by-a-helper",
        field: "@IsInt({ each: true })\n  pages: number[];",
        parameter: "@Body() dto: ReportDto, @Query() query: any",
        before: "const own = (list: number[]) => list;\n    own(dto.pages).push(query.page);",
        reported: true,
        ..CHECKED
    },
    Fields {
        name: "list-of-a-field-filled-by-a-method",
        field: "@IsInt({ each: true })\n  pages: number[];",
        parameter: "@Body() dto: ReportDto, @Query() query: any",
        before: "this.add(dto.pages, query.page);\n    return this.reports.print(dto);\n  }\n\n  private add(list: number[], page: number) {\n    list.push(page);\n    const dto: any = {};",
        reported: true,
        ..CHECKED
    },
    Fields {
        name: "number-of-a-list-kept-by-a-helper",
        field: "@IsInt({ each: true })\n  pages: number[];",
        parameter: "@Body() dto: ReportDto, @Query() query: any",
        before: "const seen: number[] = [];\n    const add = (page: number) => seen.push(page);\n    for (const page of dto.pages) add(page);\n    add(query.page);\n    this.current = seen;",
        ..CHECKED
    },
    Fields {
        name: "written-through-the-first-of-a-list",
        parameter: "@Body() dto: ReportDto, @Query() query: any",
        before: "const jobs: ReportDto[] = [];\n    jobs.push(dto);\n    Object.assign(jobs[0], query);",
        reported: true,
        ..CHECKED
    },
    Fields {
        name: "named-through-the-first-of-a-list",
        parameter: "@Body() dto: ReportDto, @Query() query: any",
        before: "const jobs: any[] = [{}];\n    jobs.unshift(dto);\n    jobs[0].pages = query.pages;",
        reported: true,
        ..CHECKED
    },
    Fields {
        name: "named-through-the-first-of-a-list-of-a-helper",
        parameter: "@Body() dto: ReportDto, @Query() query: any",
        before: "const put = (list: any[], job: any) => list.push(job);\n    const jobs: any[] = [];\n    put(jobs, dto);\n    jobs[0].pages = query.pages;",
        reported: true,
        ..CHECKED
    },
    Fields {
        name: "named-through-a-pattern-of-a-filled-list",
        parameter: "@Body() dto: ReportDto, @Query() query: any",
        before: "const jobs: any[] = [{}];\n    jobs.unshift(dto);\n    const [first] = jobs;\n    first.pages = query.pages;",
        reported: true,
        ..CHECKED
    },
    Fields {
        name: "named-through-a-computed-name",
        parameter: "@Body() dto: ReportDto, @Query() query: any",
        before: "const jobs: any = {};\n    jobs[query.name] = dto;\n    jobs.first.pages = query.pages;",
        reported: true,
        ..CHECKED
    },
    Fields {
        name: "written-through-a-copy-of-the-holder",
        parameter: "@Body() dto: ReportDto, @Query() query: any",
        before: "const job = { item: dto };\n    const copy = { ...job, by: 1 };\n    Object.assign(copy.item, query);",
        reported: true,
        ..CHECKED
    },
    Fields {
        name: "named-through-a-copy-of-a-list",
        parameter: "@Body() dto: ReportDto, @Query() query: any",
        before: "const jobs: any[] = [dto];\n    [...jobs][0].pages = query.pages;",
        reported: true,
        ..CHECKED
    },
    Fields {
        name: "named-through-the-rest-of-the-holder",
        parameter: "@Body() dto: ReportDto, @Query() query: any",
        before: "const job: any = { by: 1, item: dto };\n    const { by, ...rest } = job;\n    rest.item.pages = query.pages;",
        reported: true,
        ..CHECKED
    },
    Fields {
        name: "another-object-of-a-literal-named",
        parameter: "@Body() dto: ReportDto, @Query() query: any",
        before: "const job: any = { dto, by: {} };\n    job.by.pages = query.pages;\n    this.current = job;",
        ..CHECKED
    },
    Fields {
        name: "another-object-of-a-list-named",
        parameter: "@Body() dto: ReportDto, @Query() query: any",
        before: "const jobs: any[] = [];\n    jobs.push({});\n    jobs[0].pages = query.pages;\n    this.current = jobs;",
        ..CHECKED
    },
    Fields {
        name: "body-of-the-request-named-and-as-sent",
        pipe: "new ValidationPipe({ whitelist: true })",
        parameter: "@Req() request: any, @Body() dto: ReportDto",
        before: "request.body.pages = request.query.pages;",
        reported: true,
        ..CHECKED
    },
    Fields {
        name: "body-taken-twice-and-as-sent",
        pipe: "new ValidationPipe({ whitelist: true })",
        parameter: "@Body() body: any, @Body() dto: ReportDto, @Query() query: any",
        before: "Object.assign(body, query);",
        reported: true,
        ..CHECKED
    },
    Fields {
        name: "body-of-the-request-named",
        parameter: "@Req() request: any, @Body() dto: ReportDto",
        before: "request.body.pages = request.query.pages;",
        ..CHECKED
    },
    Fields {
        name: "beside-a-query-and-as-sent",
        pipe: "new ValidationPipe({ whitelist: true })",
        parameter: "@Body() dto: ReportDto, @Query() query: any",
        before: "this.current = query;",
        ..CHECKED
    },
    Fields {
        name: "options-of-a-check-filled-from-elsewhere",
        field: "@IsInt(adjusted)\n  pages: number;",
        reported: true,
        ..CHECKED
    },
    Fields {
        name: "options-of-several-checks",
        field: "@IsInt(each)\n  @Min(1, each)\n  pages: number;",
        ..CHECKED
    },
    Fields {
        name: "class-exported-by-default-as-a-type",
        import: "import ReportDto from \"./default-type\";",
        reported: true,
        ..CHECKED
    },
    Fields {
        name: "class-exported-by-default",
        import: "import ReportDto from \"./default\";",
        ..CHECKED
    },
    Fields {
        name: "class-of-a-namespace-of-types",
        parameter: "@Body() dto: reports.ReportDto",
        import: "import * as reports from \"./types\";",
        reported: true,
        ..CHECKED
    },
    Fields {
        name: "class-of-a-namespace",
        parameter: "@Body() dto: reports.ReportDto",
        import: "import * as reports from \"./all\";",
        ..CHECKED
    },
];

#[test]
fn a_checked_field_starts_no_flow_where_a_pipe_checks_it() {
    let tree = Tree::new();
    for case in FIELDS {
        let write = |name: &str, text: &str| tree.write(&format!("{}/{name}", case.name), text);
        let install = match case.pipe {
            "" => String::new(),
            pipe => format!("  app.useGlobalPipes({pipe});\n"),
        };
        write(
            "main.ts",
            &format!(
                "import {{ ValidationPipe }} from \"@nestjs/common\";\nimport {{ NestFactory }} from \"@nestjs/core\";\nimport {{ AppModule }} from \"./app.module\";\nimport {{ LenientPipe }} from \"./lenient.pipe\";\n\nasync function bootstrap() {{\n  const app = await NestFactory.create(AppModule);\n{install}  await app.listen(3000);\n}}\nbootstrap();\n"
            ),
        );
        write(
            "lenient.pipe.ts",
            r#"import { Injectable, PipeTransform } from "@nestjs/common";

@Injectable()
export class LenientPipe implements PipeTransform {
  transform(value: any) {
    return JSON.parse(value.title);
  }
}
"#,
        );
        write(
            "app.module.ts",
            r#"import { Module } from "@nestjs/common";
import { ReportsController } from "./reports.controller";
import { ReportsService } from "./reports.service";

@Module({ controllers: [ReportsController], providers: [ReportsService] })
export class AppModule {}
"#,
        );
        write(
            "report.dto.ts",
            &format!(
                "import {{ ApiExtraModels, ApiProperty }} from \"@nestjs/swagger\";\nimport {{ Exclude, Expose, Transform, Type }} from \"class-transformer\";\nimport {{ IsIn, IsInt, IsOptional, IsString, IsUUID, MaxLength, Min, ValidateIf }} from \"class-validator\";\n\nexport const sizes = [\"a4\", \"a5\"];\nexport const each = {{ each: false }};\nconst adjusted: any = {{}};\nObject.assign(adjusted, {{ validateIf: () => false }});\nexport const Lenient = () => ValidateIf(() => false);\nexport const lenient = ValidateIf(() => false);\nexport const Loose = () => (type: any) => ValidateIf(() => false)(type.prototype, \"pages\");\n\nexport class ReportDto {{\n  @IsString()\n  title: string;\n\n  {}\n}}\n",
                case.field
            ),
        );
        // What a test writes into an object of the class is nothing to the application.
        write(
            "report.dto.spec.ts",
            r#"import express from "express";
import { ReportDto } from "./report.dto";

const app = express();
app.post("/", (request, response) => {
  const dto: ReportDto = JSON.parse("{}");
  Object.assign(dto, request.query);
  response.json(dto);
});
"#,
        );
        write("types.ts", "export type * from \"./report.dto\";\n");
        write(
            "named.ts",
            "import type { ReportDto } from \"./report.dto\";\n\nexport { ReportDto };\n",
        );
        write("all.ts", "export * from \"./report.dto\";\n");
        write(
            "default-type.ts",
            "import type { ReportDto } from \"./report.dto\";\n\nexport default ReportDto;\n",
        );
        write(
            "default.ts",
            "import { ReportDto } from \"./report.dto\";\n\nexport default ReportDto;\n",
        );
        write(
            "reports.service.ts",
            r#"import { exec } from "node:child_process";
import { Injectable } from "@nestjs/common";
import { ReportDto } from "./report.dto";

@Injectable()
export class ReportsService {
  print(dto: ReportDto) {
    exec("lp -o pages=" + dto.pages);
  }
}
"#,
        );
        write(
            "reports.controller.ts",
            &format!(
                "import {{ exec }} from \"node:child_process\";\nimport {{ Body, Controller, Get, Post, Query, Req, ValidationPipe }} from \"@nestjs/common\";\n{}\nimport {{ Queue }} from \"bull\";\nimport {{ Repository }} from \"typeorm\";\nimport {{ merge }} from \"./merge\";\nimport {{ LenientPipe }} from \"./lenient.pipe\";\nimport {{ ReportsService }} from \"./reports.service\";\n\nclass Job {{\n  constructor(private readonly of?: any) {{}}\n\n  get item() {{\n    return this.of;\n  }}\n\n  set values(values: any) {{\n    Object.assign(this.of, values);\n  }}\n}}\n\nfunction* each(job: any) {{\n  yield job;\n}}\n\n@Controller(\"reports\")\nexport class ReportsController {{\n  current: any;\n\n  constructor(private readonly reports: ReportsService, private readonly queue: Queue, private readonly stored: Repository<any>) {{}}\n\n  @Post()\n  async print({}) {{\n    {}\n    return this.reports.print(dto);\n  }}\n}}\n",
                case.import, case.parameter, case.before
            ),
        );
    }
    let state = State::new();
    let (report, _) = json_scan(tree.path(), &state, &[]);
    let rows = finding_rows(&report);
    let mut wrong: Vec<String> = Vec::new();
    for case in FIELDS {
        let folder = format!("{}/", case.name);
        let found = rows
            .iter()
            .filter(|(class, p, _, _)| p.starts_with(&folder) && class == "command-injection")
            .count();
        if (found > 0) != case.reported {
            wrong.push(format!(
                "{}: {found} findings, reported: {}",
                case.name, case.reported
            ));
        }
    }
    assert!(wrong.is_empty(), "{wrong:#?}\nfindings: {rows:#?}");
}

/// Whether a class that is not known may be any class of the scan is worked out once, not again for
/// each class that extends one and each field it declares.
#[test]
fn many_classes_with_a_base_of_unknown_code_are_read_once() {
    let tree = Tree::new();
    let (modules, classes) = (40, 50);
    let mut imports = String::new();
    let mut controllers = Vec::new();
    for m in 0..modules {
        let mut dtos = String::new();
        let mut handlers = String::new();
        for c in 0..classes {
            dtos.push_str(&format!(
                "export class Report{c}Dto extends PartialType(Base) {{\n  @IsInt()\n  pages: number;\n}}\n\n"
            ));
            handlers.push_str(&format!(
                "  @Post(\"{c}\")\n  print{c}(@Body() dto: Report{c}Dto) {{\n    exec(\"lp -o pages=\" + dto.pages);\n  }}\n\n"
            ));
        }
        tree.write(
            &format!("reports{m}.controller.ts"),
            &format!(
                "import {{ exec }} from \"node:child_process\";\nimport {{ Body, Controller, Post }} from \"@nestjs/common\";\nimport {{ PartialType }} from \"@nestjs/swagger\";\nimport {{ IsInt }} from \"class-validator\";\n\nclass Base {{}}\n\n{dtos}@Controller(\"reports{m}\")\nexport class Reports{m}Controller {{\n{handlers}}}\n"
            ),
        );
        imports.push_str(&format!(
            "import {{ Reports{m}Controller }} from \"./reports{m}.controller\";\n"
        ));
        controllers.push(format!("Reports{m}Controller"));
    }
    tree.write(
        "app.module.ts",
        &format!(
            "import {{ Module }} from \"@nestjs/common\";\n{imports}\n@Module({{ controllers: [{}] }})\nexport class AppModule {{}}\n",
            controllers.join(", ")
        ),
    );
    tree.write(
        "main.ts",
        r#"import { ValidationPipe } from "@nestjs/common";
import { NestFactory } from "@nestjs/core";
import { AppModule } from "./app.module";

async function bootstrap() {
  const app = await NestFactory.create(AppModule);
  app.useGlobalPipes(new ValidationPipe({ transform: true }));
  await app.listen(3000);
}
bootstrap();
"#,
    );
    let state = State::new();
    let started = std::time::Instant::now();
    let (report, _) = json_scan(tree.path(), &state, &[]);
    let took = started.elapsed();
    let rows = finding_rows(&report);
    assert!(rows.is_empty(), "{} findings", rows.len());
    assert!(took < std::time::Duration::from_secs(60), "{took:?}");
}

/// A class that is handed on as a type is a class to the compiler, whatever a framework finds in
/// the metadata: a method of it runs where the code calls it.
#[test]
fn a_method_of_a_class_handed_on_as_a_type_is_followed() {
    for (index, import) in [
        (
            "export type * from \"./runner\";\n",
            "import type { Runner }",
        ),
        (
            "import type { Runner } from \"./runner\";\n\nexport { Runner };\n",
            "import type { Runner }",
        ),
        (
            "import type { Runner } from \"./runner\";\n\nexport default Runner;\n",
            "import type Runner",
        ),
    ] {
        let tree = Tree::new();
        tree.write("index.ts", index);
        tree.write(
            "runner.ts",
            "import { exec } from \"node:child_process\";\n\nexport class Runner {\n  run(size: string) {\n    exec(\"lp -o \" + size);\n  }\n}\n",
        );
        tree.write(
            "job.ts",
            &format!(
                "{import} from \"./index\";\n\nexport class Job {{\n  constructor(private readonly runner: Runner) {{}}\n\n  start(size: string) {{\n    this.runner.run(size);\n  }}\n}}\n"
            ),
        );
        tree.write(
            "server.ts",
            r#"import express from "express";
import { Job } from "./job";
import { runnerOf } from "runner-registry";

const app = express();
const job = new Job(runnerOf("a4"));
app.get("/", (request, response) => {
  job.start(String(request.query.size));
  response.end();
});
"#,
        );
        let state = State::new();
        let (report, _) = json_scan(tree.path(), &state, &[]);
        assert_eq!(finding_rows(&report).len(), 1, "{index}");
    }
}

/// A function that the handlers of many classes share takes objects of too many classes to know one
/// field of them: the work stays within bounds, the ledger says so, and what it prints is reported.
#[test]
fn an_object_of_very_many_classes_counts_as_not_checked() {
    let scan = |classes: usize, functions: usize| {
        let tree = Tree::new();
        let (mut dtos, mut handlers, mut chain) = (String::new(), String::new(), String::new());
        for c in 0..classes {
            dtos.push_str(&format!(
                "export class Report{c}Dto {{\n  @IsInt()\n  pages: number;\n}}\n\n"
            ));
            handlers.push_str(&format!(
                "  @Post(\"{c}\")\n  print{c}(@Body() dto: Report{c}Dto) {{\n    step0(dto);\n  }}\n\n"
            ));
        }
        for f in 0..functions {
            chain.push_str(&format!(
                "function step{f}(dto: any) {{\n  step{}(dto);\n}}\n\n",
                f + 1
            ));
        }
        tree.write(
            "reports.controller.ts",
            &format!(
                "import {{ exec }} from \"node:child_process\";\nimport {{ Body, Controller, Post, UsePipes, ValidationPipe }} from \"@nestjs/common\";\nimport {{ IsInt }} from \"class-validator\";\n\n{dtos}{chain}function step{functions}(dto: any) {{\n  exec(\"lp -o pages=\" + dto.pages);\n}}\n\n@Controller(\"reports\")\n@UsePipes(new ValidationPipe({{ transform: true }}))\nexport class ReportsController {{\n{handlers}}}\n"
            ),
        );
        let state = State::new();
        let started = std::time::Instant::now();
        let (report, _) = json_scan(tree.path(), &state, &[]);
        let row = "coarser:checked-types:max_checked_classes";
        (
            finding_rows(&report).len(),
            report.to_string().contains(row),
            started.elapsed(),
        )
    };
    let (findings, is_capped, _) = scan(20, 2);
    assert_eq!((findings, is_capped), (0, false));
    let (findings, is_capped, took) = scan(1000, 500);
    assert_eq!((findings, is_capped), (1, true));
    assert!(took < std::time::Duration::from_secs(60), "{took:?}");
}
