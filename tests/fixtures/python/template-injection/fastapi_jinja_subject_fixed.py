from fastapi import FastAPI
from jinja2 import Template

app = FastAPI()


@app.get("/receipts/subject")
async def receipt_subject(customer: str):
    subject = Template("Dear {{ customer }}, thank you for your order.").render(customer=customer)
    return {"subject": subject}
