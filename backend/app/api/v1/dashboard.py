from fastapi import APIRouter, Depends, Response
from sqlalchemy.orm import Session

from backend.app.auth.dependencies import get_current_user, require_role
from backend.app.core.database import get_db
from backend.app.models.enums import UserRole
from backend.app.schemas.audit import DashboardStats, PersonalDashboardStats
from backend.app.services.dashboard_service import dashboard_stats, personal_dashboard_stats


router = APIRouter(prefix="/dashboard", tags=["Dashboard"])


@router.get("/me", response_model=PersonalDashboardStats)
def get_personal_dashboard(response: Response, user=Depends(get_current_user), db: Session = Depends(get_db)):
    response.headers["Cache-Control"] = "no-store"
    return personal_dashboard_stats(db, user.id)


@router.get("/stats", response_model=DashboardStats, dependencies=[Depends(require_role(UserRole.ADMIN))])
def get_dashboard_stats(response: Response, db: Session = Depends(get_db)):
    response.headers["Cache-Control"] = "no-store"
    return dashboard_stats(db)
