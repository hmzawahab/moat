from api.investigation_service import router as investigation_router
from api.main import app

app.include_router(investigation_router)
