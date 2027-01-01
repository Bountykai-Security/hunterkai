//! Values FastAPI and Pydantic check before the code reads them, end to end through the binary:
//! typed parameters, enumerations and the declared fields of request models clear a flow, and
//! every way the code has to put a value of its own in their place keeps it.
//!
//! One synthetic application holds every case, each in a file of its own, and one scan reports
//! them all.

#![allow(clippy::unwrap_used, clippy::expect_used)]

mod common;

use common::{State, Tree, finding_rows, json_scan};

/// The head every case file starts with: imports, a router and a sink.
const HEAD: &str = r#"import enum
import os
import uuid
from typing import Annotated, Optional

from fastapi import APIRouter, Request
from pydantic import (
    BaseModel,
    Field,
    PlainValidator,
    PositiveInt,
    UUID4,
    conint,
    field_validator,
    model_validator,
)

router = APIRouter()


def convert(options):
    os.system(f"convert --batch {options}")


class Shape(str, enum.Enum):
    ROUND = "round"
    SQUARE = "square"


class Size(BaseModel):
    width: PositiveInt
    label: str


class Job(BaseModel):
    owner: uuid.UUID
    parent: Optional[uuid.UUID] = None
    copies: Annotated[int, Field(gt=0)] = 1
    shape: Shape = Shape.ROUND
    size: Size
    sizes: list[Size] = []
    title: str
"#;

/// The cases: a file name under `jobs/`, its handler, and whether it is reported.
const CASES: &[(&str, &str, bool)] = &[
    (
        "uuid_parameter.py",
        r#"
@router.post("/jobs/{job_id}")
async def run(job_id: UUID4):
    convert(job_id)
"#,
        false,
    ),
    (
        "optional_uuid_parameter.py",
        r#"
@router.post("/jobs")
async def run(job_id: uuid.UUID | None = None):
    convert(job_id)
"#,
        false,
    ),
    (
        "positive_parameter.py",
        r#"
@router.post("/jobs")
async def run(copies: PositiveInt = 1):
    convert(copies)
"#,
        false,
    ),
    (
        "constrained_alias_parameter.py",
        r#"
Copies = conint(gt=0, lt=100)


@router.post("/jobs")
async def run(copies: Copies = 1):
    convert(copies)
"#,
        false,
    ),
    (
        "enumeration_parameter.py",
        r#"
@router.post("/jobs/{shape}")
async def run(shape: Shape):
    convert(shape.value)
"#,
        false,
    ),
    (
        "text_parameter.py",
        r#"
@router.post("/jobs/{shape}")
async def run(shape: str):
    convert(shape)
"#,
        true,
    ),
    // An enumeration that makes a member of any text it is given.
    (
        "open_enumeration_parameter.py",
        r#"
class AnyShape(str, enum.Enum):
    ROUND = "round"

    @classmethod
    def _missing_(cls, value):
        member = str.__new__(cls, value)
        member._value_ = value
        return member


@router.post("/jobs/{shape}")
async def run(shape: AnyShape):
    convert(shape.value)
"#,
        true,
    ),
    // The validator's own result, which nothing checks.
    (
        "replaced_parameter.py",
        r#"
def as_given(value):
    return value


@router.post("/jobs/{copies}")
async def run(copies: Annotated[int, PlainValidator(as_given)]):
    convert(copies)
"#,
        true,
    ),
    (
        "uuid_field.py",
        r#"
@router.post("/jobs")
async def run(job: Job):
    convert(job.owner)
    convert(job.parent)
    convert(job.copies)
    convert(job.shape.value)
"#,
        false,
    ),
    (
        "text_field.py",
        r#"
@router.post("/jobs")
async def run(job: Job):
    convert(job.title)
"#,
        true,
    ),
    (
        "whole_model.py",
        r#"
@router.post("/jobs")
async def run(job: Job):
    convert(job.model_dump())
"#,
        true,
    ),
    (
        "nested_field.py",
        r#"
@router.post("/jobs")
async def run(job: Job):
    convert(job.size.width)
    for size in job.sizes:
        convert(size.width)
"#,
        false,
    ),
    (
        "nested_text_field.py",
        r#"
@router.post("/jobs")
async def run(job: Job):
    for size in job.sizes:
        convert(size.label)
"#,
        true,
    ),
    // The object handed on, built by the code, and read by its own methods.
    (
        "handed_on.py",
        r#"
class Batch(Job):
    def options(self):
        return f"{self.copies} {self.shape.value}"


def start(batch: Batch):
    convert(batch.options())


@router.post("/jobs")
async def run(request: Request):
    batch = Batch(**await request.json())
    convert(batch.owner)
    start(batch)
"#,
        false,
    ),
    // Assignments are not checked.
    (
        "assigned_field.py",
        r#"
@router.post("/jobs")
async def run(job: Job, request: Request):
    job.owner = request.headers["x-owner"]
    convert(job.owner)
"#,
        true,
    ),
    (
        "assigned_by_name.py",
        r#"
@router.post("/jobs")
async def run(job: Job, request: Request):
    for name, value in request.query_params.items():
        setattr(job, name, value)
    convert(job.owner)
"#,
        true,
    ),
    (
        "plain_field_validator.py",
        r#"
class LooseJob(Job):
    @field_validator("owner", mode="plain")
    @classmethod
    def as_given(cls, value):
        return value


@router.post("/jobs")
async def run(job: LooseJob):
    convert(job.owner)
"#,
        true,
    ),
    (
        "wrap_model_validator.py",
        r#"
class LooseJob(Job):
    @model_validator(mode="wrap")
    @classmethod
    def as_given(cls, data, handler):
        return cls.model_construct(**data)


@router.post("/jobs")
async def run(job: LooseJob):
    convert(job.owner)
"#,
        true,
    ),
    // A validator of another field, and one that sees the checked value.
    (
        "other_field_validators.py",
        r#"
class StrictJob(Job):
    @field_validator("title", mode="plain")
    @classmethod
    def short(cls, value):
        return value[:20]

    @field_validator("copies")
    @classmethod
    def few(cls, value):
        return min(value, 5)


@router.post("/jobs")
async def run(job: StrictJob):
    convert(job.owner)
    convert(job.copies)
"#,
        false,
    ),
    // Built without the check.
    (
        "constructed.py",
        r#"
@router.post("/jobs")
async def run(request: Request):
    job = Job.model_construct(**await request.json())
    convert(job.owner)
"#,
        true,
    ),
    // A subclass that declares the field as text, read through its base class.
    (
        "redeclared_field.py",
        r#"
class NamedJob(Job):
    owner: str


def start(job: Job):
    convert(job.owner)


@router.post("/jobs")
async def run(job: NamedJob):
    start(job)
"#,
        true,
    ),
    // The same declaration in a class nothing checks.
    (
        "plain_class.py",
        r#"
class Draft:
    owner: uuid.UUID

    def __init__(self, owner):
        self.owner = owner


@router.post("/jobs")
async def run(request: Request):
    draft = Draft(request.query_params["owner"])
    convert(draft.owner)
"#,
        true,
    ),
];

#[test]
fn a_checked_value_clears_a_flow_and_a_replaced_one_keeps_it() {
    let tree = Tree::new();
    for (file, handler, _) in CASES {
        tree.write(&format!("jobs/{file}"), &format!("{HEAD}{handler}"));
    }
    let state = State::new();
    let (report, _) = json_scan(tree.path(), &state, &[]);
    let rows = finding_rows(&report);
    let mut wrong = Vec::new();
    for (file, _, reported) in CASES {
        let path = format!("jobs/{file}");
        let found = rows
            .iter()
            .any(|(c, p, _, _)| c == "command-injection" && *p == path);
        if found != *reported {
            wrong.push(format!(
                "{path}: {}",
                if *reported { "missing" } else { "reported" }
            ));
        }
    }
    assert!(wrong.is_empty(), "{wrong:#?}\nfindings: {rows:#?}");
}
