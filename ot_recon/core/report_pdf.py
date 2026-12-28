"""Print only OT-Recon's in-memory reports. No URL or arbitrary file inputs."""

from datetime import datetime, timezone
from io import BytesIO

from ot_recon import __version__
from ot_recon.core import report_html


class PDFError(Exception):
    pass


def _stamp(raw, title, generated, writer_type):
    # Preserve Chromium's internal links, accessible structure and outline.
    writer = writer_type(clone_from=BytesIO(raw))
    writer.pdf_header = "%PDF-1.7"
    writer.add_metadata({
        "/Title": title, "/Author": "OT-Recon", "/Creator": f"OT-Recon {__version__}",
        "/Subject": "Operational technology assessment",
        "/CreationDate": generated, "/ModDate": generated,
    })
    output = BytesIO()
    writer.write(output)
    return output.getvalue()


def _print_documents(documents):
    try:
        from playwright.sync_api import Error, sync_playwright
        from pypdf import PdfWriter
    except ImportError as exc:
        raise PDFError("PDF export requires the pdf extra. Run python -m pip install '.[pdf]'.") from exc

    generated = datetime.now(timezone.utc).strftime("D:%Y%m%d%H%M%SZ")
    results = []
    try:
        with sync_playwright() as runtime:
            for channel in (None, "chrome", "msedge"):
                try:
                    browser = runtime.chromium.launch(channel=channel, chromium_sandbox=True)
                    break
                except Error:
                    continue
            else:
                raise PDFError("Cannot start a sandboxed browser. Run python -m playwright install chromium "
                               "or install Chrome or Edge.")
            try:
                page = browser.new_page(offline=True, java_script_enabled=False, service_workers="block")
                page.emulate_media(media="print")
                for title, markup in documents:
                    page.set_content(markup)
                    # Only trusted layout operations run via the browser automation context.
                    page.evaluate("""() => {
                        document.querySelectorAll('details').forEach(d => d.open = true);
                        for (const table of document.querySelectorAll('table.data')) {
                            const row = table.rows[0];
                            if (!table.tHead && row && row.querySelector('th') && !row.querySelector('td'))
                                table.createTHead().append(row);
                        }
                    }""")
                    footer = (
                        '<div style="width:100%;margin:0 14mm;font:9px Arial;color:#31555a;'
                        'border-top:1px solid #acc1c4;padding-top:4px;display:flex;justify-content:space-between">'
                        f'<span>{title}</span><span>Page <span class="pageNumber"></span> of '
                        '<span class="totalPages"></span></span></div>'
                    )
                    raw = page.pdf(prefer_css_page_size=True, print_background=True, tagged=True,
                                   outline=True, display_header_footer=True, header_template="<span></span>",
                                   footer_template=footer)
                    results.append(_stamp(raw, title, generated, PdfWriter))
            finally:
                browser.close()
    except PDFError:
        raise
    except Exception as exc:
        raise PDFError(f"PDF rendering failed ({type(exc).__name__}). Check the browser and PDF dependencies.") from exc
    return results


def _print_pair(documents):
    return _print_documents(documents)


def export_dossier(content, path):
    raw, = _print_documents([("OT-Recon Asset Dossier", content)])
    with report_html._new_report(path, binary=True) as stream:
        stream.write(raw)


def export_pdf(data, path, **options):
    """Render both variants before opening either destination."""
    documents = [
        ("OT-Recon Engineering Report", report_html.render_html(data, **options)),
        ("OT-Recon Executive Brief", report_html.render_executive_html(data, **options)),
    ]
    engineering, executive = _print_pair(documents)
    companion = report_html.executive_path(path, ".pdf")
    with report_html._new_report(companion, binary=True) as brief, report_html._new_report(path, binary=True) as full:
        full.write(engineering)
        brief.write(executive)
        brief.flush()
    print(f"[+] PDF reports written to {path} and {companion}")
