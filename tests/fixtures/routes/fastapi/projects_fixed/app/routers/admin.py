from fastapi import APIRouter, Depends
from sqlalchemy.orm import Session

from app.store import Project, get_session

router = APIRouter()


@router.get("/projects")
def all_projects(session: Session = Depends(get_session)):
    return session.query(Project).all()


@router.get("/projects/{project_id}")
def any_project(project_id: int, session: Session = Depends(get_session)):
    return session.get(Project, project_id)
