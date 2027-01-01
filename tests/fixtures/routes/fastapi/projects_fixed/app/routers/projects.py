from fastapi import APIRouter, Depends, HTTPException
from sqlalchemy.orm import Session

from app.security import get_current_user
from app.store import Project, get_session

router = APIRouter(prefix="/projects")


@router.get("/")
def list_projects(user=Depends(get_current_user), session: Session = Depends(get_session)):
    return session.query(Project).filter_by(owner_id=user["id"]).all()


@router.get("/{project_id}")
def read_project(project_id: int, user=Depends(get_current_user), session: Session = Depends(get_session)):
    project = session.get(Project, project_id)
    if project is None or project.owner_id != user["id"]:
        raise HTTPException(status_code=404)
    return {"id": project.id, "name": project.name}


@router.put("/{project_id}")
def rename_project(project_id: int, name: str, user=Depends(get_current_user), session: Session = Depends(get_session)):
    project = session.get(Project, project_id)
    if project is None or project.owner_id != user["id"]:
        raise HTTPException(status_code=404)
    project.name = name
    session.commit()
    return {"id": project.id, "name": project.name}


@router.delete("/{project_id}")
def delete_project(project_id: int, user=Depends(get_current_user), session: Session = Depends(get_session)):
    project = session.get(Project, project_id)
    if project is None or project.owner_id != user["id"]:
        raise HTTPException(status_code=404)
    session.delete(project)
    session.commit()
    return {"deleted": project_id}
