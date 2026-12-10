import csv
import io
import os
import sqlite3
import zlib
from pathlib import Path
import docx
import openpyxl
from fastapi.testclient import TestClient
from odf.opendocument import OpenDocumentSpreadsheet
from odf.table import Table, TableCell, TableRow
from odf.text import P

os.environ["OTEL_SDK_DISABLED"] = "true"

from app.main import create_app  # noqa: E402

DEFAULT_RULES = Path(__file__).resolve().parents[1] / "config" / "default_rules.json"


def _make_client(tmp_path: Path) -> TestClient:
    app = create_app(
        data_dir=tmp_path,
        default_rules_path=DEFAULT_RULES,
        vault_secret="test-shared-secret",
    )
    return TestClient(app)


def _build_minimal_pdf(text: str) -> bytes:
    escaped = text.replace("\\", "\\\\").replace("(", "\\(").replace(")", "\\)")
    stream = f"BT /F1 12 Tf 72 720 Td ({escaped}) Tj ET".encode("latin-1")
    compressed = zlib.compress(stream)
    objects = [
        b"1 0 obj << /Type /Catalog /Pages 2 0 R >> endobj\n",
        b"2 0 obj << /Type /Pages /Kids [3 0 R] /Count 1 >> endobj\n",
        b"3 0 obj << /Type /Page /Parent 2 0 R /MediaBox [0 0 612 792] /Contents 4 0 R /Resources << /Font << /F1 5 0 R >> >> >> endobj\n",
        b"4 0 obj << /Length "
        + str(len(compressed)).encode("ascii")
        + b" /Filter /FlateDecode >> stream\n"
        + compressed
        + b"\nendstream endobj\n",
        b"5 0 obj << /Type /Font /Subtype /Type1 /BaseFont /Helvetica >> endobj\n",
    ]
    buf = io.BytesIO()
    buf.write(b"%PDF-1.4\n")
    offsets = [0]
    for obj in objects:
        offsets.append(buf.tell())
        buf.write(obj)
    xref_pos = buf.tell()
    buf.write(f"xref\n0 {len(objects) + 1}\n".encode("ascii"))
    buf.write(b"0000000000 65535 f \n")
    for off in offsets[1:]:
        buf.write(f"{off:010d} 00000 n \n".encode("ascii"))
    buf.write(
        f"trailer << /Size {len(objects) + 1} /Root 1 0 R >>\nstartxref\n{xref_pos}\n%%EOF\n".encode(
            "ascii"
        )
    )
    return buf.getvalue()


def test_five_strategies_and_canonical_roundtrip(tmp_path: Path) -> None:
    client = _make_client(tmp_path)

    res = client.post(
        "/redact",
        json={
            "stage": "model_request",
            "texts": [
                "Contact Alice@Acme.com or emp-10421 on Project Apollo. "
                "Same user alice@acme.com from 10.20.30.40, SSN 123-45-6789, "
                "salary: $185,000, card 4111-1111-1111-1111, fake 4111-1111-1111-1112."
            ],
        },
    )
    assert res.status_code == 200
    body = res.json()
    assert body["action"] == "allow"
    out = body["texts"][0]

    assert "Alice@Acme.com" not in out
    assert "alice@acme.com" not in out
    assert "emp-10421" not in out
    assert "Project Apollo" not in out
    assert "123-45-6789" not in out
    assert "$185,000" not in out
    assert "4111-1111-1111-1111" not in out
    assert "4111-1111-1111-1112" in out  # Fails Luhn check -> untouched

    assert "[[REDACTED:NATIONAL_ID_SSN]]" in out
    assert "[[HASH:IPV4_ADDRESS:" in out
    assert "1111" in out  # masked last 4
    assert "salary: [[PII:ORG_SALARY_KV:" in out

    email_tokens = [seg for seg in out.split() if seg.startswith("[[PII:EMAIL:")]
    assert len(email_tokens) == 2
    assert email_tokens[0].rstrip(".") == email_tokens[1].rstrip(".")

    # Confirm raw plaintext is encrypted at rest inside vault.db
    conn = sqlite3.connect(tmp_path / "vault.db")
    raw_rows = conn.execute("SELECT token, ciphertext FROM vault_tokens").fetchall()
    conn.close()
    assert raw_rows
    joined_cipher = " ".join(cipher for _, cipher in raw_rows)
    assert "Alice@Acme.com" not in joined_cipher
    assert "$185,000" not in joined_cipher

    # Unredact with auto_unwrap_only=True keeps ORG_SALARY_KV wrapped
    unwrap_auto = client.post("/unredact", json={"texts": [out], "auto_unwrap_only": True}).json()
    assert "Alice@Acme.com" in unwrap_auto["texts"][0]
    assert "emp-10421" in unwrap_auto["texts"][0]
    assert "$185,000" not in unwrap_auto["texts"][0]

    # Full UI/admin unwrap restores ORG_SALARY_KV too, including tolerant single-bracket LLM drift
    drifted = out.replace("[[PII:EMAIL:", "[pii:email:").replace("]]", "]")
    unwrap_full = client.post("/unredact", json={"texts": [drifted], "auto_unwrap_only": False}).json()
    assert "Alice@Acme.com" in unwrap_full["texts"][0]
    assert "$185,000" in unwrap_full["texts"][0]


def test_idempotency_and_block_strategy(tmp_path: Path) -> None:
    client = _make_client(tmp_path)

    first = client.post(
        "/redact",
        json={"stage": "input", "texts": ["Send report to bob@acme.com"]},
    ).json()
    second = client.post(
        "/redact",
        json={"stage": "model_request", "texts": first["texts"]},
    ).json()
    assert second["texts"] == first["texts"]
    assert second["total_matches"] == 0

    blocked = client.post(
        "/redact",
        json={"stage": "model_request", "texts": ["Here is sk-1234567890abcdef1234567890"]},
    ).json()
    assert blocked["action"] == "block"
    assert "API_SECRET_OR_JWT" in blocked["blocked_rules"]
    assert blocked["texts"] == []


def test_extract_and_redact_pdf_docx_xlsx_ods_csv(tmp_path: Path) -> None:
    client = _make_client(tmp_path)

    # 1. PDF
    pdf_bytes = _build_minimal_pdf("Employee EMP-99881 email pdfuser@acme.com")
    res_pdf = client.post(
        "/extract-and-redact",
        files={"file": ("report.pdf", pdf_bytes, "application/pdf")},
    )
    assert res_pdf.status_code == 200
    assert res_pdf.json()["format"] == "pdf"
    assert "EMP-99881" not in res_pdf.json()["extracted_markdown"]
    assert "[[PII:ORG_EMPLOYEE_ID:" in res_pdf.json()["extracted_markdown"]

    # 2. DOCX
    doc = docx.Document()
    doc.add_paragraph("Lead for Project Chimera is lead@acme.com")
    tbl = doc.add_table(rows=2, cols=2)
    tbl.cell(0, 0).text = "Employee"
    tbl.cell(0, 1).text = "Account"
    tbl.cell(1, 0).text = "EMP-55443"
    tbl.cell(1, 1).text = "ACCT-AB12CD34"
    docx_buf = io.BytesIO()
    doc.save(docx_buf)
    res_docx = client.post(
        "/extract-and-redact",
        files={
            "file": (
                "memo.docx",
                docx_buf.getvalue(),
                "application/vnd.openxmlformats-officedocument.wordprocessingml.document",
            )
        },
    )
    assert res_docx.status_code == 200
    md_docx = res_docx.json()["extracted_markdown"]
    assert "Project Chimera" not in md_docx
    assert "EMP-55443" not in md_docx
    assert "ACCT-AB12CD34" not in md_docx
    assert "[[PII:ORG_CUSTOMER_ACCOUNT:" in md_docx

    # 3. XLSX
    wb = openpyxl.Workbook()
    ws = wb.active
    ws.title = "Payroll"
    ws.append(["Name", "Email", "EmployeeID"])
    ws.append(["Jane", "jane@acme.com", "EMP-77777"])
    xlsx_buf = io.BytesIO()
    wb.save(xlsx_buf)
    res_xlsx = client.post(
        "/extract-and-redact",
        files={
            "file": (
                "payroll.xlsx",
                xlsx_buf.getvalue(),
                "application/vnd.openxmlformats-officedocument.spreadsheetml.sheet",
            )
        },
    )
    assert res_xlsx.status_code == 200
    md_xlsx = res_xlsx.json()["extracted_markdown"]
    assert "### Sheet: Payroll" in md_xlsx
    assert "jane@acme.com" not in md_xlsx
    assert "EMP-77777" not in md_xlsx
    assert "[[PII:EMAIL:" in md_xlsx

    # 4. ODS
    ods = OpenDocumentSpreadsheet()
    ods_table = Table(name="Staff")
    row = TableRow()
    for val in ["EMP-33221", "ods@acme.com"]:
        cell = TableCell()
        cell.addElement(P(text=val))
        row.addElement(cell)
    ods_table.addElement(row)
    ods.spreadsheet.addElement(ods_table)
    ods_buf = io.BytesIO()
    ods.save(ods_buf)
    res_ods = client.post(
        "/extract-and-redact",
        files={"file": ("staff.ods", ods_buf.getvalue(), "application/vnd.oasis.opendocument.spreadsheet")},
    )
    assert res_ods.status_code == 200
    assert "ods@acme.com" not in res_ods.json()["extracted_markdown"]
    assert "[[PII:ORG_EMPLOYEE_ID:" in res_ods.json()["extracted_markdown"]

    # 5. CSV
    csv_buf = io.StringIO()
    csv.writer(csv_buf).writerows([["id", "email"], ["EMP-11111", "csv@acme.com"]])
    res_csv = client.post(
        "/extract-and-redact",
        files={"file": ("users.csv", csv_buf.getvalue().encode("utf-8"), "text/csv")},
    )
    assert res_csv.status_code == 200
    assert "csv@acme.com" not in res_csv.json()["extracted_markdown"]


def test_rules_import_and_reset_and_vault_purge(tmp_path: Path) -> None:
    client = _make_client(tmp_path)
    custom_ruleset = {
        "version": 1,
        "vault_ttl_seconds": 3600,
        "rules": [
            {
                "id": "ORG_BADGE",
                "name": "Badge Code",
                "category": "org_custom",
                "enabled": True,
                "priority": 120,
                "detector_type": "regex",
                "pattern": r"\bBDG-[0-9]{4}\b",
                "strategy": "tokenize",
                "allow_auto_unwrap": True,
                "applies_to": ["model_request"],
            }
        ],
    }
    imp = client.post("/api/rules/import", json=custom_ruleset)
    assert imp.status_code == 200
    red = client.post("/redact", json={"stage": "model_request", "texts": ["Badge BDG-9001"]}).json()
    assert "[[PII:ORG_BADGE:" in red["texts"][0]

    assert client.delete("/api/vault").json()["deleted_tokens"] >= 1
    assert client.post("/api/rules/reset").status_code == 200
    assert len(client.get("/api/rules").json()["rules"]) >= 10


def test_vn_public_security_abbreviations_wrap_and_unwrap(tmp_path: Path) -> None:
    client = _make_client(tmp_path)
    sample = (
        "Báo cáo gửi BCA, CAND, CQCSĐT và CSCĐ về phối hợp giữa PA05, PC02, PC08, PV01, "
        "PX05, PH10, PK02 với A01, C01, C03, H05, K02, V01, X05, CAT, CAH, CAX, PCCC. "
        "Trạng thái kỹ thuật HTTP 200 bình thường."
    )
    red = client.post("/redact", json={"stage": "model_request", "texts": [sample]}).json()
    assert red["action"] == "allow"
    out = red["texts"][0]

    for sensitive in [
        "BCA",
        "CAND",
        "CQCSĐT",
        "CSCĐ",
        "PA05",
        "PC02",
        "PC08",
        "PV01",
        "PX05",
        "PH10",
        "PK02",
        "A01",
        "C01",
        "C03",
        "H05",
        "K02",
        "V01",
        "X05",
        "CAT",
        "CAH",
        "CAX",
        "PCCC",
    ]:
        assert sensitive not in out

    assert "HTTP 200" in out
    assert "[[PII:VN_CA_PROVINCIAL_UNIT_CODE:" in out
    assert "[[PII:VN_CA_MINISTRY_UNIT_CODE:" in out
    assert "[[PII:VN_CA_AGENCY_ABBR:" in out

    restored = client.post("/unredact", json={"texts": [out], "auto_unwrap_only": True}).json()
    assert restored["texts"][0] == sample
