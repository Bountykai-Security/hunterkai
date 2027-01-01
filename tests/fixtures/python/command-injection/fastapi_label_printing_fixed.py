import subprocess
from enum import Enum

from fastapi import APIRouter
from pydantic import UUID4, PositiveInt

router = APIRouter(prefix="/parcel-labels")


class Media(str, Enum):
    SMALL = "A6"
    LARGE = "A5"


@router.post("/{label_id}/print")
def print_label(label_id: UUID4, copies: PositiveInt = 1, media: Media = Media.SMALL):
    command = f"lp -d labels -n {copies} -o media={media.value} /srv/labels/{label_id}.pdf"
    subprocess.run(command, shell=True, check=True)
    return {"printed": copies}
