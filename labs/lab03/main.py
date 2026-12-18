import sqlite3
from contextlib import asynccontextmanager

from fastapi import FastAPI, HTTPException, Query, status

from labs.lab03 import repository
from labs.lab03.database import initialize_database
from labs.lab03.schemas import (
    CategoryCreate,
    CategoryRead,
    RecordCreate,
    RecordRead,
    RecordReplace,
)
from shared import student


@asynccontextmanager
async def lifespan(app: FastAPI):
    initialize_database()
    yield


app = FastAPI(
    title="Облік часу опрацювання повідомлень (Варіант 9)",
    description="Сервіс обліку тривалості перевірки повідомлень про події безпеки. Одиниця вимірювання: minutes (хвилини).",
    version="1.0.0",
    lifespan=lifespan,
)


@app.get("/ping", tags=["System"])
def ping():
    return {"status": "ok"}


@app.get("/student", tags=["System"])
def get_student():
    return {
        "student_name": getattr(
            student,
            "student_name",
            getattr(student, "STUDENT_NAME", "Копанишин Мар'яна Романівна"),
        ),
        "group_name": getattr(
            student, "group_name", getattr(student, "GROUP_NAME", "КБ-102")
        ),
        "variant_number": getattr(
            student, "variant_number", getattr(student, "VARIANT_NUMBER", 9)
        ),
    }


@app.get("/categories", response_model=list[CategoryRead], tags=["Categories"])
def read_categories():
    return repository.get_categories()


@app.post(
    "/categories",
    response_model=CategoryRead,
    status_code=status.HTTP_201_CREATED,
    tags=["Categories"],
)
def create_category(category: CategoryCreate):
    try:
        cat_id = repository.create_category(category.name)
        return {"id": cat_id, "name": category.name}
    except ValueError as e:
        raise HTTPException(status_code=409, detail=str(e))


@app.delete(
    "/categories/{category_id}",
    status_code=status.HTTP_204_NO_CONTENT,
    tags=["Categories"],
)
def delete_category(category_id: int):
    try:
        success = repository.delete_category(category_id)
        if not success:
            raise HTTPException(status_code=404, detail="Категорію не знайдено.")
    except ValueError as e:
        raise HTTPException(status_code=409, detail=str(e))


@app.get("/records", response_model=list[RecordRead], tags=["Records"])
def read_records(
    category_id: int | None = Query(None, gt=0),
    status: str | None = None,
    min_value: float | None = Query(None, ge=0),
    q: str | None = Query(None, min_length=1, max_length=120),
    limit: int = Query(20, ge=1, le=100),
    offset: int = Query(0, ge=0),
):
    return repository.get_records(
        category_id=category_id,
        status=status,
        min_value=min_value,
        q=q,
        limit=limit,
        offset=offset,
    )


@app.get("/records/{record_id}", response_model=RecordRead, tags=["Records"])
def read_record(record_id: int):
    record = repository.get_record_by_id(record_id)
    if not record:
        raise HTTPException(status_code=404, detail="Запис не знайдено.")
    return record


@app.post(
    "/records",
    response_model=RecordRead,
    status_code=status.HTTP_201_CREATED,
    tags=["Records"],
)
def create_record(record: RecordCreate):
    try:
        rec_id = repository.create_record(
            record.code, record.title, record.category_id, record.value, record.status
        )
        created = repository.get_record_by_id(rec_id)
        return created
    except LookupError as e:
        raise HTTPException(status_code=404, detail=str(e))
    except ValueError as e:
        raise HTTPException(status_code=409, detail=str(e))


@app.put("/records/{record_id}", response_model=RecordRead, tags=["Records"])
def replace_record(record_id: int, record: RecordReplace):
    existing = repository.get_record_by_id(record_id)
    if not existing:
        raise HTTPException(status_code=404, detail="Запис не знайдено.")
    try:
        repository.update_record(
            record_id,
            record.code,
            record.title,
            record.category_id,
            record.value,
            record.status,
        )
        return repository.get_record_by_id(record_id)
    except LookupError as e:
        raise HTTPException(status_code=404, detail=str(e))
    except ValueError as e:
        raise HTTPException(status_code=409, detail=str(e))


@app.delete(
    "/records/{record_id}", status_code=status.HTTP_204_NO_CONTENT, tags=["Records"]
)
def delete_record(record_id: int):
    success = repository.delete_record(record_id)
    if not success:
        raise HTTPException(status_code=404, detail="Запис не знайдено.")


@app.post(
    "/records/bulk",
    response_model=list[RecordRead],
    status_code=status.HTTP_201_CREATED,
    tags=["Records"],
)
def bulk_create_records(records: list[RecordCreate]):
    if not (1 <= len(records) <= 100):
        raise HTTPException(
            status_code=422, detail="Пакет повинен містити від 1 до 100 елементів."
        )

    data_dicts = [r.model_dump() for r in records]
    try:
        created_ids = repository.bulk_create_records(data_dicts)
        return [repository.get_record_by_id(rid) for rid in created_ids]
    except sqlite3.IntegrityError as e:
        error_msg = str(e)
        if "FOREIGN KEY" in error_msg:
            raise HTTPException(
                status_code=404, detail="Одна з вказаних категорій не існує."
            )
        raise HTTPException(
            status_code=409,
            detail="Конфлікт унікальності (дублікат коду всередині пакета або в базі).",
        )
