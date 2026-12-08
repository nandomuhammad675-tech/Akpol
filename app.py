"""Entrypoint Hugging Face Spaces (ZeroGPU / Gradio SDK) untuk SCAMGUARD v2.5.

Catatan penting ZeroGPU + Gradio 5/6:
  1. `GRADIO_SSR_MODE=false` mencegah server SSR Gradio merebut port 7860
     dari Uvicorn ([Errno 98] address already in use).
  2. `import spaces` wajib berada paling awal SEBELUM `torch` diimpor.
  3. Minimal satu fungsi didekorasi `@spaces.GPU` agar lolos pemeriksaan ZeroGPU.
  4. Seluruh UI kustom SCAMGUARD tetap tampil penuh di `/` dan API di `/api/*`.
"""
from __future__ import annotations

import inspect
import os
import sys
from pathlib import Path

# Nonaktifkan Gradio SSR agar tidak merebut port 7860 dari FastAPI/Uvicorn
os.environ["GRADIO_SSR_MODE"] = "false"

# WAJIB paling pertama (sebelum torch / CUDA) untuk Hugging Face ZeroGPU
try:
    import spaces
except ImportError:
    spaces = None

ROOT_DIR = Path(__file__).resolve().parent
BACKEND_DIR = ROOT_DIR / "backend"
if str(BACKEND_DIR) not in sys.path:
    sys.path.insert(0, str(BACKEND_DIR))

import uvicorn
import main


def _analyze_for_gradio(url: str) -> str:
    if not (url or "").strip():
        return "Masukkan URL terlebih dahulu."
    res = main._build_check_result(url, skip_live_fetch=False, use_llm=True)
    return (
        f"Hasil: {res['name']} ({res['threat_type']})\n"
        f"Skor Risiko: {res['score']}/100\n"
        f"Penjelasan: {res['explanation']}\n"
        f"Rekomendasi: {res['recommendation']}"
    )


if spaces is not None:
    @spaces.GPU(duration=30)
    def gpu_analyze_url(url: str) -> str:
        return _analyze_for_gradio(url)
else:
    gpu_analyze_url = _analyze_for_gradio


app = main.app

# Mount pendamping Gradio di /gradio dengan SSR MATI (UI utama tetap di /)
try:
    import gradio as gr

    with gr.Blocks(title="SCAMGUARD AI") as _demo:
        gr.Markdown("## SCAMGUARD AI — Companion API\nBuka halaman utama di `/` untuk dashboard lengkap.")
        _in = gr.Textbox(label="URL atau pesan berisi link", placeholder="https://contoh.com")
        _out = gr.Textbox(label="Hasil Analisis", lines=5)
        gr.Button("Periksa URL").click(fn=gpu_analyze_url, inputs=_in, outputs=_out)

    mount_kwargs: dict = {"path": "/gradio"}
    if "ssr_mode" in inspect.signature(gr.mount_gradio_app).parameters:
        mount_kwargs["ssr_mode"] = False
    app = gr.mount_gradio_app(main.app, _demo, **mount_kwargs)
except Exception as _e:
    print(f"[app.py] Gradio companion dilewati: {_e}")


if __name__ == "__main__":
    port = int(os.getenv("PORT", os.getenv("GRADIO_SERVER_PORT", "7860")))
    print(f"[app.py] Starting SCAMGUARD on 0.0.0.0:{port} (SSR disabled)")
    uvicorn.run(app, host="0.0.0.0", port=port)
