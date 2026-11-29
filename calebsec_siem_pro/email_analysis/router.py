import json
import os
from contextlib import closing
from datetime import datetime, timezone

from fastapi import APIRouter, Depends, File, Form, HTTPException, Request, UploadFile
from fastapi.responses import RedirectResponse, Response
from starlette.concurrency import run_in_threadpool

from .parser import MAX_BYTES, analyze


def load_investigation(connection, ident):
    row = connection.execute(
        """
        SELECT i.result, a.id, c.id
        FROM email_investigations AS i
        LEFT JOIN alerts AS a ON a.id = i.alert_id
        LEFT JOIN cases AS c ON c.id = i.case_id AND c.alert_id = a.id
        WHERE i.id = ?
        """,
        (ident,),
    ).fetchone()
    if row is None:
        raise HTTPException(404, "Investigation not found")
    return json.loads(row[0]), row[1], row[2]


def configured_indicators(name):
    return {
        entry.strip().lower()
        for entry in os.getenv(name, "").split(",")
        if entry.strip()
    }


def build_router(
    templates, db, require_admin, protected_action, csrf_token, validate_csrf
):
    router = APIRouter(prefix="/email-analysis")

    def page(request, ident=None, error=None):
        with closing(db.connect()) as connection:
            recent = connection.execute(
                "SELECT id, created, result FROM email_investigations ORDER BY id DESC LIMIT 30"
            ).fetchall()
            result, alert, case = (
                load_investigation(connection, ident)
                if ident is not None
                else (None, None, None)
            )
        history = []
        for row_id, created, stored in recent:
            summary = json.loads(stored)
            history.append(
                {
                    "id": row_id,
                    "created": created,
                    "subject": summary["subject"],
                    "score": summary["score"],
                }
            )
        return templates.TemplateResponse(
            request=request,
            name="email_analysis.html",
            context={
                "csrf_token": csrf_token(request),
                "history": history,
                "result": result,
                "ident": ident,
                "error": error,
                "alert": alert,
                "case": case,
            },
            headers={"Cache-Control": "no-store"},
            status_code=400 if error else 200,
        )

    @router.get("")
    def index(request: Request, ident: int | None = None, admin=Depends(require_admin)):
        return page(request, ident)

    def save_investigation(request, raw, admin):
        try:
            result = analyze(
                raw,
                configured_indicators("EMAIL_TRUSTED_AUTHSERV_IDS"),
                configured_indicators("EMAIL_BLOCKLIST"),
            )
        except ValueError as exc:
            return page(request, error=str(exc))
        now = datetime.now(timezone.utc).isoformat()
        with closing(db.connect()) as connection, connection:
            ident = connection.execute(
                "INSERT INTO email_investigations(created, actor, result) VALUES (?, ?, ?)",
                (now, admin, json.dumps(result)),
            ).lastrowid
        db.log_audit_event(admin, "email_analysis", f"Investigation {ident} saved")
        return RedirectResponse(f"/email-analysis?ident={ident}", status_code=303)

    @router.post("")
    async def submit(
        request: Request,
        headers: str = Form(""),
        upload: UploadFile | None = File(None),
        csrf: str = Form(...),
        admin=Depends(protected_action),
    ):
        validate_csrf(request, csrf)
        if upload and upload.filename:
            raw = await upload.read(MAX_BYTES + 1)
        else:
            raw = headers
        return await run_in_threadpool(save_investigation, request, raw, admin)

    @router.post("/{ident}/escalate")
    def escalate(
        ident: int,
        request: Request,
        csrf: str = Form(...),
        action: str = Form(...),
        admin=Depends(protected_action),
    ):
        validate_csrf(request, csrf)
        if action not in ("alert", "case"):
            raise HTTPException(400, "Invalid action")
        now = datetime.now(timezone.utc).isoformat()
        with closing(db.connect()) as connection, connection:
            connection.execute("BEGIN IMMEDIATE")
            result, alert, case = load_investigation(connection, ident)
            if alert is None:
                alert = connection.execute(
                    """
                    INSERT INTO alerts(
                        rule, severity, src_ip, description, mitre, first_seen,
                        last_seen, tactic, risk_score
                    ) VALUES (?, ?, '', ?, 'T1566', ?, ?, 'Initial Access', ?)
                    """,
                    (
                        "Email Header Investigation",
                        result["severity"],
                        f"Email investigation #{ident} via analyst escalation",
                        now,
                        now,
                        result["score"],
                    ),
                ).lastrowid
                connection.execute(
                    "UPDATE email_investigations SET alert_id = ?, case_id = NULL WHERE id = ?",
                    (alert, ident),
                )
            if action == "case" and case is None:
                case = connection.execute(
                    "INSERT INTO cases(alert_id, title, notes) VALUES (?, ?, ?)",
                    (
                        alert,
                        f"Email investigation #{ident}",
                        "Review email evidence before confirming phishing.",
                    ),
                ).lastrowid
                connection.execute(
                    "UPDATE email_investigations SET case_id = ? WHERE id = ?",
                    (case, ident),
                )
        db.log_audit_event(
            admin, "email_escalation", f"Investigation {ident} action {action}"
        )
        return RedirectResponse(f"/email-analysis?ident={ident}", status_code=303)

    @router.get("/{ident}/export")
    def export(ident: int, admin=Depends(require_admin)):
        with closing(db.connect()) as connection:
            result, _, _ = load_investigation(connection, ident)
        return Response(
            json.dumps(result, indent=2),
            media_type="application/json",
            headers={
                "Content-Disposition": f'attachment; filename="email-investigation-{ident}.json"',
                "Cache-Control": "no-store",
            },
        )

    return router
