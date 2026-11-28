import json
import socket
import zipfile

import pytest
from PIL import Image

import branding
import documents


# ---------------------------------------------------------------- SSRF protection

@pytest.mark.parametrize("url", [
    "http://127.0.0.1:8080", "http://localhost", "http://169.254.169.254/latest/meta-data",
    "http://10.0.0.1", "http://192.168.1.1", "http://[::1]/", "file:///etc/passwd", "ftp://example.com",
])
def test_non_public_and_non_http_urls_are_blocked(url, tmp_path):
    with pytest.raises(branding.BrandingError):
        branding.detect(url, str(tmp_path))


def test_dns_rebinding_is_blocked_at_connection_time(monkeypatch):
    """First lookup says public, second (at connect) says cloud metadata.
    The connection-time check must catch the second answer."""
    answers = iter([("93.184.216.34", 80), ("169.254.169.254", 80)])
    real = socket.getaddrinfo

    def fake(host, port, *args, **kwargs):
        if host == "rebind.test":
            ip, p = next(answers)
            return [(socket.AF_INET, socket.SOCK_STREAM, 6, "", (ip, p))]
        return real(host, port, *args, **kwargs)

    monkeypatch.setattr(socket, "getaddrinfo", fake)
    with pytest.raises(branding.BrandingError, match="non-public"):
        branding.fetch("http://rebind.test/", 1000)


def test_redirect_to_private_address_is_blocked(monkeypatch):
    handler = branding.SafeRedirects()
    with pytest.raises(branding.BrandingError):
        handler.redirect_request(None, None, 302, "Found", {}, "http://169.254.169.254/")


# ---------------------------------------------------------------- HTML parsing

def test_header_logo_ranks_above_customer_logos():
    html = """<html><head><link rel="apple-touch-icon" href="/icon.png">
      <meta name="theme-color" content="#123456"><meta charset="utf-8"></head><body>
      <section class="customers"><img src="/c/acme-logo.png"></section>
      <header><nav><img class="site-logo" src="/brand/logo.png"></nav></header></body></html>"""
    p = branding.BrandParser()
    p.feed(html)
    ranked = sorted(p.candidates, key=lambda c: branding.PRIORITY.get(c[0], 9))
    assert ranked[0] == ("header logo image", "/brand/logo.png")
    assert ranked[-1] == ("other logo image on page", "/c/acme-logo.png")
    assert p.theme_color == "#123456"


def test_logo_colors_ignore_background_and_text():
    img = Image.new("RGBA", (40, 40), (255, 255, 255, 0))       # transparent background
    for x in range(10, 30):
        for y in range(10, 30):
            img.putpixel((x, y), (83, 58, 253, 255))           # brand purple
    img.putpixel((0, 0), (0, 0, 0, 255))                        # black text pixel
    assert branding.logo_colors(img)[0] in ("#533AFD", "#533AFC", "#523AFD", "#543AFD")


# ---------------------------------------------------------------- saving branding

def test_save_branding_darkens_unreadable_colors_and_converts_logo(tmp_path):
    logo = tmp_path / "logo.jpg"
    Image.new("RGB", (300, 80), (30, 80, 160)).save(logo)
    result = branding.save(str(tmp_path), str(logo), "#FCDA51", "#3F7DAF", None, None)
    assert result["branding"]["primary"] != "#FCDA51" and result["notes"]
    assert branding.contrast_with_white(result["branding"]["primary"]) >= 4.5
    assert (tmp_path / "branding" / "logo.png").is_file()
    assert json.loads((tmp_path / "branding" / "branding.json").read_text())["primary_original"] == "#FCDA51"


@pytest.mark.parametrize("kwargs", [{"primary": "red"}, {"primary": "#12345G"}])
def test_save_branding_rejects_bad_colors(tmp_path, kwargs):
    with pytest.raises(branding.BrandingError):
        branding.save(str(tmp_path), None, kwargs["primary"], None, None, None)


def test_save_branding_rejects_svg_and_missing_files(tmp_path):
    svg = tmp_path / "logo.svg"
    svg.write_text("<svg/>")
    with pytest.raises(branding.BrandingError, match="SVG"):
        branding.save(str(tmp_path), str(svg), None, None, None, None)
    with pytest.raises(branding.BrandingError, match="not found"):
        branding.save(str(tmp_path), str(tmp_path / "nope.png"), None, None, None, None)


def test_candidate_cleanup_only_removes_our_own_files(tmp_path):
    cand = tmp_path / "branding" / "candidates"
    cand.mkdir(parents=True)
    (cand / "logo-1.png").write_bytes(b"old")
    (cand / "keep-me.txt").write_text("user file")
    with pytest.raises(branding.BrandingError):
        branding.detect("http://127.0.0.1", str(tmp_path))     # fails before cleanup
    assert (cand / "keep-me.txt").exists()


# ---------------------------------------------------------------- documents

BODY = """# 1. Purpose
This policy applies to **everyone**.

# 2. Rules
- MFA is mandatory.
1. Review access quarterly.

| Role | Person |
|---|---|
| Owner | Omer |

Offboarding within [TO CONFIRM: 24 hours].
"""


def docx_xml(path, part):
    with zipfile.ZipFile(path) as z:
        return z.read(part).decode()


def test_document_has_logo_footer_fields_and_highlight(tmp_path):
    logo = tmp_path / "l.png"
    Image.new("RGB", (300, 80), (30, 80, 160)).save(logo)
    branding.save(str(tmp_path), str(logo), "#1F4E79", None, None, None)
    path = documents.build(str(tmp_path), "policy", "Access Control Policy", "Access Control Policy",
                           BODY, "Acme Ltd.", "Omer, CTO", "Dana, CEO", criteria=["CC6.1"])
    assert path.endswith("policies/access-control-policy.docx")
    with zipfile.ZipFile(path) as z:
        assert any(n.startswith("word/media/") for n in z.namelist())             # logo embedded
    header = docx_xml(path, "word/header1.xml")
    assert "r:embed" in header                                                     # logo in the header
    footer = docx_xml(path, "word/footer1.xml")
    assert "PAGE" in footer and "NUMPAGES" in footer and "Acme Ltd." in footer
    body = docx_xml(path, "word/document.xml")
    assert 'w:highlight w:val="yellow"' in body and "TO CONFIRM" in body
    assert "Document control" in body and "Version history" in body and "1F4E79" in body


def test_document_without_branding_uses_company_name(tmp_path):
    path = documents.build(str(tmp_path), "template", "Onboarding checklist", "Onboarding Checklist",
                           BODY, "Acme Ltd.", "HR", "CEO")
    assert "/templates/" in path
    assert "Acme Ltd." in docx_xml(path, "word/header1.xml")


def test_legal_banner_and_safe_filenames(tmp_path):
    path = documents.build(str(tmp_path), "template", "../../etc/evil NDA", "NDA", BODY, "Acme", "a", "b",
                           legal_review=True)
    assert path.startswith(str(tmp_path.resolve())) and path.endswith("templates/etc-evil-nda.docx")
    assert "review with legal counsel" in docx_xml(path, "word/document.xml")


def test_invalid_document_kind_is_rejected(tmp_path):
    with pytest.raises(ValueError):
        documents.build(str(tmp_path), "macro", "x", "x", BODY, "a", "b", "c")


# ---------------------------------------------------------------- real websites (optional)

@pytest.mark.network
def test_detects_python_org_branding(tmp_path):
    result = branding.detect("https://www.python.org", str(tmp_path))
    assert result["logos"] and result["logos"][0]["source"] == "header logo image"
    assert result["colors"][0]["hex"].startswith("#3")
