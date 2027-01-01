//! Request headers end to end through the binary: they choose no open redirect, however a
//! framework hands them to the code, and they start every other flow. The path, the query and
//! the body of a request still choose a redirect, also when they are read from the same object
//! as the headers.
//!
//! One synthetic application holds every case, each in a file of its own, and one scan reports
//! them all.

#![allow(clippy::unwrap_used, clippy::expect_used)]

mod common;

use common::{State, Tree, finding_rows, json_scan};

/// The cases: a file, its text, and the classes reported in it.
const CASES: &[(&str, &str, &[&str])] = &[
    (
        "shop/flask_headers.py",
        r#"import os

from flask import Blueprint, redirect, request

pages = Blueprint("pages", __name__)


@pages.post("/basket")
def add_to_basket():
    return redirect(request.headers.get("Referer") or "/basket")


@pages.post("/coupon")
def add_coupon():
    prefix = request.environ.get("HTTP_X_SCRIPT_NAME", "")
    return redirect(f"{prefix}/basket")


@pages.post("/print")
def print_basket():
    os.system("lp -o media=" + request.headers["X-Media"])
    return redirect(request.referrer)
"#,
        &["command-injection"],
    ),
    (
        "shop/flask_url.py",
        r#"from flask import Blueprint, redirect, request

pages = Blueprint("pages", __name__)


@pages.get("/leave")
def leave():
    return redirect(request.environ["QUERY_STRING"])
"#,
        &["open-redirect"],
    ),
    (
        "shop/flask_cookie.py",
        r#"from flask import Blueprint, redirect, request

pages = Blueprint("pages", __name__)


@pages.get("/resume")
def resume():
    return redirect(request.cookies["resume_at"])
"#,
        &["open-redirect"],
    ),
    (
        "shop/fastapi_headers.py",
        r#"import os
from typing import Annotated

from fastapi import APIRouter, Header
from fastapi.responses import RedirectResponse

router = APIRouter()


@router.post("/basket")
async def add_to_basket(referer: str = Header("/basket")):
    return RedirectResponse(referer, status_code=303)


@router.post("/coupon")
async def add_coupon(referer: Annotated[str | None, Header()] = None):
    return RedirectResponse(referer or "/basket", status_code=303)


@router.post("/print")
async def print_basket(x_media: Annotated[str, Header()]):
    os.system("lp -o media=" + x_media)
"#,
        &["command-injection"],
    ),
    (
        "shop/fastapi_query.py",
        r#"from typing import Annotated

from fastapi import APIRouter, Query
from fastapi.responses import RedirectResponse

router = APIRouter()


@router.get("/leave")
async def leave(target: Annotated[str, Query()]):
    return RedirectResponse(target)
"#,
        &["open-redirect"],
    ),
    (
        "web/nest_headers.ts",
        r#"import { exec } from "node:child_process";
import { Controller, Headers, Post, Res } from "@nestjs/common";
import type { Response } from "express";

@Controller("basket")
export class BasketController {
  @Post()
  add(@Headers("referer") referer: string, @Res() res: Response) {
    res.redirect(referer);
  }

  @Post("print")
  print(@Headers("x-media") media: string) {
    exec("lp -o media=" + media);
  }
}
"#,
        &["command-injection"],
    ),
    (
        "web/nest_query.ts",
        r#"import { Controller, Get, Query, Res } from "@nestjs/common";
import type { Response } from "express";

@Controller("leave")
export class LeaveController {
  @Get()
  leave(@Query("target") target: string, @Res() res: Response) {
    res.redirect(target);
  }
}
"#,
        &["open-redirect"],
    ),
];

#[test]
fn a_header_starts_every_flow_but_an_open_redirect() {
    let tree = Tree::new();
    for (path, text, _) in CASES {
        tree.write(path, text);
    }
    let state = State::new();
    let (report, _) = json_scan(tree.path(), &state, &[]);
    let rows = finding_rows(&report);
    for (path, _, expected) in CASES {
        let found: Vec<&str> = rows
            .iter()
            .filter(|(_, p, _, _)| p == path)
            .map(|(class, _, _, _)| class.as_str())
            .collect();
        assert_eq!(found, *expected, "{path}\nfindings: {rows:#?}");
    }
}
