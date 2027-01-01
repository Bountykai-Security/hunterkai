//! Query parameters end to end through the binary: what a request puts into them reaches a sink
//! with nothing left undecided, so the finding is a Candidate and listed by default. They are
//! read through the URL API (`searchParams.get(...)`) or come as the props of a Next.js page.
//! The dynamic segments of a page's address come percent-encoded, so where the encoding rules
//! out most harm, a finding that starts there is Plausible.
//!
//! One synthetic application holds every case, each in a file of its own, and one scan reports
//! them all.

#![allow(clippy::unwrap_used, clippy::expect_used)]

mod common;

use common::{State, Tree, finding_rows, json_scan};

/// A file, its text, and the class and tier of each finding reported in it.
type Case = (
    &'static str,
    &'static str,
    &'static [(&'static str, &'static str)],
);

const CASES: &[Case] = &[
    (
        "app/api/ping/route.ts",
        r#"import { exec } from "node:child_process";
import { NextRequest, NextResponse } from "next/server";

export async function GET(request: NextRequest) {
  exec("ping -c 1 " + request.nextUrl.searchParams.get("host"));
  return NextResponse.json({ sent: true });
}
"#,
        &[("command-injection", "candidate")],
    ),
    // Every value of a parameter, every value, and every name with its value.
    (
        "app/api/render/route.ts",
        r#"import { exec } from "node:child_process";
import { NextRequest, NextResponse } from "next/server";

export async function GET(request: NextRequest) {
  const { searchParams } = request.nextUrl;
  exec("render " + searchParams.getAll("file").join(" "));
  for (const value of searchParams.values()) {
    exec("render --label " + value);
  }
  for (const [name, value] of searchParams.entries()) {
    exec("render --" + name + "=" + value);
  }
  exec("render --query " + searchParams.toString());
  return NextResponse.json({ done: true });
}
"#,
        &[
            ("command-injection", "candidate"),
            ("command-injection", "candidate"),
            ("command-injection", "candidate"),
            ("command-injection", "candidate"),
        ],
    ),
    // The report has this one as Plausible, for no other reason than its rule, which is held for
    // review.
    (
        "app/api/continue/route.ts",
        r#"import { NextRequest, NextResponse } from "next/server";

export async function GET(request: NextRequest) {
  const params = new URLSearchParams(request.nextUrl.search);
  return NextResponse.redirect(params.get("next") ?? "https://www.example.com/");
}
"#,
        &[("open-redirect", "candidate")],
    ),
    // A number, an argument no shell reads, and the parameters of a fixed URL.
    (
        "app/api/pages/route.ts",
        r#"import { execFile } from "node:child_process";
import { NextRequest, NextResponse } from "next/server";

export async function GET(request: NextRequest) {
  const { searchParams } = request.nextUrl;
  const page = Number(searchParams.get("page") ?? "1");
  execFile("render-page", ["--page", String(page), "--title", searchParams.get("title") ?? ""]);
  const query = new URLSearchParams({ q: searchParams.get("q") ?? "" });
  const found = await fetch(`https://search.example.com/pages?${query}`);
  return NextResponse.json(await found.json());
}
"#,
        &[],
    ),
    // A parameter is a text and no query operator, until the code parses it.
    (
        "app/api/products/route.ts",
        r#"import { MongoClient } from "mongodb";
import { NextRequest, NextResponse } from "next/server";

export async function GET(request: NextRequest) {
  const { searchParams } = request.nextUrl;
  const client = await MongoClient.connect("mongodb://localhost:27017");
  const collection = client.db("shop").collection("products");
  const offer = await collection.findOne({ code: searchParams.get("offer") });
  const filter = JSON.parse(searchParams.get("filter") ?? "{}");
  const products = await collection.find(filter).toArray();
  return NextResponse.json({ offer, products });
}
"#,
        &[("nosql-injection", "candidate")],
    ),
    (
        "app/search/page.tsx",
        r#"import { exec } from "node:child_process";

type Props = { searchParams: Promise<{ q?: string }> };

export default async function SearchPage({ searchParams }: Props) {
  const { q = "error" } = await searchParams;
  exec("grep " + q + " /var/log/app.log");
  return <p>{q}</p>;
}
"#,
        &[("command-injection", "candidate")],
    ),
    // The props of a client component, and those of releases that hand them over at once.
    (
        "app/history/page.jsx",
        r#""use client";

import { use } from "react";

const HistoryPage = (props) => {
  const { step } = use(props.searchParams);
  return <button onClick={() => eval("go(" + step + ")")}>Back</button>;
};

export default HistoryPage;
"#,
        &[("code-injection", "candidate")],
    ),
    (
        "app/archive/[year]/page.tsx",
        r#"import { exec } from "node:child_process";
import { redirect } from "next/navigation";

export default function ArchivePage({ params, searchParams }) {
  exec("zgrep " + searchParams.q + " /var/log/archive.gz");
  exec("list-archive " + params.year);
  if (!searchParams.q) redirect("/archive/" + params.year);
  return null;
}
"#,
        &[
            ("command-injection", "candidate"),
            ("command-injection", "plausible"),
        ],
    ),
    // A content file named by a segment, with an extension behind it, stays in its folder.
    (
        "app/posts/[slug]/page.tsx",
        r#"import { readPost } from "../../../lib/posts";

export default async function PostPage({ params }: { params: Promise<{ slug: string }> }) {
  const { slug } = await params;
  return <article>{readPost(slug)}</article>;
}
"#,
        &[],
    ),
    (
        "lib/posts.ts",
        r#"import { readFileSync } from "node:fs";
import { join } from "node:path";

const folder = join(process.cwd(), "content");

export function readPost(slug: string) {
  return readFileSync(join(folder, `${slug}.md`), "utf8");
}
"#,
        &[("path-traversal", "plausible")],
    ),
    // A segment that stands alone names a host or a program, encoded or not.
    (
        "app/regions/[region]/page.tsx",
        r#"import { execFile } from "node:child_process";
import { redirect } from "next/navigation";

export default async function RegionPage({ params }: { params: Promise<{ region: string }> }) {
  const { region } = await params;
  const status = await fetch(`https://${region}/status`);
  execFile(region, ["--version"]);
  if (!status.ok) redirect("https://" + region + "/login");
  redirect("/regions/list?from=" + region);
}
"#,
        &[
            ("ssrf", "candidate"),
            ("command-injection", "plausible"),
            ("open-redirect", "plausible"),
        ],
    ),
    // The same names in functions that Next.js does not call.
    (
        "components/results.tsx",
        r#"import { exec } from "node:child_process";

export default function Results({ searchParams }) {
  exec("grep " + searchParams.q + " /var/log/app.log");
  return null;
}
"#,
        &[],
    ),
    (
        "app/help/page.tsx",
        r#"import { exec } from "node:child_process";

export function preview({ searchParams }) {
  exec("grep " + searchParams.q + " /srv/help.txt");
}

export default function HelpPage() {
  preview({ searchParams: { q: "contact" } });
  return null;
}
"#,
        &[],
    ),
];

#[test]
fn query_parameters_give_listed_candidates() {
    let tree = Tree::new();
    for (path, text, _) in CASES {
        tree.write(path, text);
    }
    let state = State::new();
    let (report, _) = json_scan(tree.path(), &state, &[]);
    let rows = finding_rows(&report);
    for (path, _, expected) in CASES {
        let found: Vec<(&str, &str)> = rows
            .iter()
            .filter(|(_, p, _, _)| p == path)
            .map(|(class, _, _, tier)| (class.as_str(), tier.as_str()))
            .collect();
        assert_eq!(found, *expected, "{path}\nfindings: {rows:#?}");
    }
    let finding_in = |path: &str| {
        let findings = report["findings"].as_array().unwrap();
        let found = findings.iter().find(|f| f["location"]["path"] == path);
        found.unwrap()
    };
    let redirect = finding_in("app/api/continue/route.ts");
    assert_eq!(redirect["blocking_cause"], "held-rule");
    // The finding says what is open: whether the encoded text does harm there.
    let post = finding_in("lib/posts.ts");
    assert_eq!(post["blocking_cause"], "undecided-condition");
    let sink_step = post["witness"].as_array().unwrap().last().unwrap();
    assert!(
        sink_step["note"].as_str().is_some_and(
            |n| n.contains("only if the text does harm although it is percent-encoded")
        ),
        "{sink_step:#}"
    );
}

/// Folder names alone show no framework: in a project that imports nothing of Next.js, a `page`
/// file under `app/` is a file like any other.
#[test]
fn a_page_file_is_a_page_only_where_next_js_is_used() {
    let tree = Tree::new();
    tree.write(
        "app/search/page.jsx",
        r#"import { exec } from "node:child_process";

export default async function SearchPage({ searchParams }) {
  const { q } = await searchParams;
  exec("grep " + q + " /var/log/app.log");
}
"#,
    );
    let state = State::new();
    let (report, _) = json_scan(tree.path(), &state, &[]);
    assert_eq!(finding_rows(&report), []);

    tree.write(
        "app/layout.jsx",
        "import Link from \"next/link\";\n\nexport default function Layout({ children }) {\n  return <main><Link href=\"/\">Home</Link>{children}</main>;\n}\n",
    );
    let (report, _) = json_scan(tree.path(), &state, &[]);
    let rows = finding_rows(&report);
    assert_eq!(rows.len(), 1, "{rows:#?}");
    assert_eq!(
        (rows[0].0.as_str(), rows[0].3.as_str()),
        ("command-injection", "candidate")
    );
}
