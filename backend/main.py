from contextlib import asynccontextmanager
import logging

from fastapi import FastAPI

from api.routes import router
from database.init_db import create_tables
from security.ml_classifier import get_model

logging.basicConfig(level=logging.INFO, format="%(asctime)s %(levelname)s %(name)s: %(message)s")


@asynccontextmanager
async def lifespan(app: FastAPI):
    create_tables()
    logging.getLogger("gateway").info("ML model loaded: %s", get_model().available)
    yield


app = FastAPI(title="E-Commerce AI Security Gateway", version="2.0.0", lifespan=lifespan)
app.include_router(router)


@app.get("/")
def root():
    return {"message": "E-Commerce AI Security Gateway is running", "docs": "/docs"}
