from fastapi import FastAPI, HTTPException
from pydantic import BaseModel

app = FastAPI()


class Subscription:
    def __init__(self, owner):
        self.owner = owner
        self.seats = 1
        self.tier = "basic"
        self.notes = ""


SUBSCRIPTIONS = {"team-alpha": Subscription("team-alpha")}


class SubscriptionUpdate(BaseModel):
    notes: str


@app.patch("/subscriptions/{name}")
async def patch_subscription(name: str, changes: SubscriptionUpdate):
    subscription = SUBSCRIPTIONS.get(name)
    if subscription is None:
        raise HTTPException(status_code=404)
    subscription.notes = changes.notes
    return vars(subscription)
