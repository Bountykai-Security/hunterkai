from fastapi import FastAPI, HTTPException

app = FastAPI()


class Subscription:
    def __init__(self, owner):
        self.owner = owner
        self.seats = 1
        self.tier = "basic"
        self.notes = ""


SUBSCRIPTIONS = {"team-alpha": Subscription("team-alpha")}


@app.patch("/subscriptions/{name}")
async def patch_subscription(name: str, changes: dict):
    subscription = SUBSCRIPTIONS.get(name)
    if subscription is None:
        raise HTTPException(status_code=404)
    for field, value in changes.items():
        setattr(subscription, field, value)
    return vars(subscription)
