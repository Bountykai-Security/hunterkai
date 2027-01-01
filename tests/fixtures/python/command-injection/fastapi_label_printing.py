import subprocess

from fastapi import APIRouter
from pydantic import UUID4, PositiveInt

router = APIRouter(prefix="/parcel-labels")


@router.post("/{label_id}/print")
def print_label(label_id: UUID4, copies: PositiveInt = 1, media: str = "A6"):
    command = f"lp -d labels -n {copies} -o media={media} /srv/labels/{label_id}.pdf"
    subprocess.run(command, shell=True, check=True)
    return {"printed": copies}
