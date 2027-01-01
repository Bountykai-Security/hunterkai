FROM python:3.13-slim
WORKDIR /planetarium
COPY . .
ENV DOME_STAGE=development
CMD ["python", "-m", "dome.doors"]
