def handler(
    db: Optional[Session],
    req: "Request",
    q: Annotated[str, Query()],
    files: List[UploadFile],
    m: models.User | None,
    u: Union[int, str],
    raw,
) -> Dict[str, Any]:
    return db
