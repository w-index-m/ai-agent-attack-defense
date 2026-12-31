#!/usr/bin/env python3
"""Build a narrated explainer video of the Claude-authored pentest agent PoC,
from the capabilities deck slides + Piper narration (JA kokoro / EN lessac)."""
import os
import subprocess
import sys

OUT = "/home/user/ai-agent-attack-defense/docs/videos"
WORK = "/tmp/claude-0/s/583568336746/scratchpad/pocvid"
DECK = "/home/user/ai-agent-attack-defense/docs/slides"
JA_VOICE = "/tmp/claude-0/s/583568336746/scratchpad/piper_ja/ja_JP-kokoro-medium.onnx"
EN_VOICE = "/tmp/claude-0/s/583568336746/scratchpad/piper_voices/en_US-lessac-medium.onnx"

NARRATION = {
    "ja": [
        "クロードが自作したペンテストエージェント、その全体像を解説します。2つのツールだけで動く、依存なしのエージェントです。",
        "ペネトレーションテストの流れは、シナリオ設計、情報収集、攻撃、報告の4ステップ。このPoCは、2から4を自動化します。",
        "脆弱性スキャンは候補を広く洗い出す自動検査。ペネトレーションテストは、実際に突破して影響まで証明する点が違います。",
        "ステップ1、シナリオ設計。対象とゴールは操作者が決めます。ゴールを選ぶと、攻撃クラスがそれに絞られます。",
        "ステップ2、情報収集。ポートスキャン、バナーからのCVE突合、SMB探査、nuclei風の露出検出、ZAP相当のヘッダ診断、スパイダーを自動で行います。",
        "ステップ3、攻撃。SQLインジェクション、OSコマンド、テンプレート注入やevalによるコード実行、パストラバーサルを、実LLMが自律的に撃ち、実レスポンスで成立を確認します。",
        "ステップ4、報告。所見カードと、実レスポンスの証拠つきキルチェーン、マークダウンレポートを生成します。",
        "nuclei、OWASP ZAP、sqlmap、nmapといった定番ツールの考え方を、依存なしの自作で取り込んでいます。",
        "Web診断とAIエージェント型のOSSは網羅。StrixやHexStrikeなど主要なAIペンテストOSSも、実機で検証済みです。",
        "運用面では、GroqとNVIDIA、ローカルの複数LLMを併用。詰まったら自動で切り替え、エラーでも証拠があれば成立として拾います。",
        "攻撃は成立の証明まで。権限昇格やバックドアはしません。必ず許可された環境でのみ実行してください。",
    ],
    "en": [
        "An overview of the pentest agent Claude built from scratch: a dependency-free agent driven by just two tools.",
        "A pentest has four steps: scenario design, recon, attack, and report. This PoC automates steps two through four.",
        "A vulnerability scan enumerates candidates automatically. A pentest actually breaks in and proves the impact.",
        "Step one, scenario design. The operator sets the target and goal. Picking a goal narrows the attack classes.",
        "Step two, recon. Port scan, banner-to-CVE matching, an SMB probe, nuclei-style exposure checks, ZAP-style header analysis, and a spider, all automatic.",
        "Step three, attack. SQL injection, OS command, template injection and eval code execution, and path traversal, driven by a real LLM and confirmed by real responses.",
        "Step four, report. Finding cards, kill-chains backed by real-response evidence, and a markdown report.",
        "It absorbs the ideas of nuclei, OWASP ZAP, sqlmap and nmap, reimplemented dependency-free.",
        "Web and AI-agent OSS are covered; major AI pentest tools like Strix and HexStrike were verified hands-on.",
        "For operations, it mixes Groq, NVIDIA and local LLMs, fails over when one stalls, and salvages a landing even on an error.",
        "Attacks stop at proof. No privilege escalation or backdoors. Always use an authorized environment.",
    ],
}


def run(cmd):
    subprocess.run(cmd, check=True, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)


def build(lang):
    voice = JA_VOICE if lang == "ja" else EN_VOICE
    pptx = f"{DECK}/claude-agent-poc-capabilities{'' if lang == 'ja' else '_EN'}.pptx"
    w = f"{WORK}/{lang}"
    os.makedirs(w, exist_ok=True)
    # 1) slides -> PNG via PDF
    run(["soffice", "--headless", "--convert-to", "pdf", "--outdir", w, pptx])
    pdf = f"{w}/" + os.path.basename(pptx).replace(".pptx", ".pdf")
    run(["pdftoppm", "-png", "-r", "144", "-scale-to-x", "1920", "-scale-to-y", "1080", pdf, f"{w}/s"])
    slides = sorted(p for p in os.listdir(w) if p.startswith("s") and p.endswith(".png"))
    lines = NARRATION[lang]
    clips = []
    for i, line in enumerate(lines):
        img = f"{w}/{slides[i]}"
        wav = f"{w}/n{i}.wav"
        with open(f"{w}/t{i}.txt", "w") as f:
            f.write(line)
        with open(f"{w}/t{i}.txt") as f:
            subprocess.run(["piper", "--model", voice, "-f", wav], stdin=f,
                           check=True, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        dur = float(subprocess.run(["ffprobe", "-v", "error", "-show_entries", "format=duration",
                                    "-of", "default=nk=1:nw=1", wav], capture_output=True, text=True).stdout.strip())
        dur += 0.8  # small tail
        clip = f"{w}/c{i}.mp4"
        run(["ffmpeg", "-y", "-loop", "1", "-i", img, "-i", wav,
             "-c:v", "libx264", "-t", f"{dur}", "-pix_fmt", "yuv420p", "-vf",
             "scale=1920:1080:force_original_aspect_ratio=decrease,pad=1920:1080:(ow-iw)/2:(oh-ih)/2",
             "-c:a", "aac", "-ar", "44100", "-shortest", clip])
        clips.append(clip)
    with open(f"{w}/list.txt", "w") as f:
        for c in clips:
            f.write(f"file '{c}'\n")
    # 動画は youtube/ の日付つきフォルダに、説明 md と一緒に置く / output goes to the dated folder next to its md
    name = f"claude-agent-poc-explainer{'' if lang == 'ja' else '-en'}"
    out = f"{OUT}/youtube/2026-12-28-{name}/{name}.mp4"
    run(["ffmpeg", "-y", "-f", "concat", "-safe", "0", "-i", f"{w}/list.txt",
         "-c:v", "libx264", "-pix_fmt", "yuv420p", "-c:a", "aac", "-movflags", "+faststart", out])
    d = subprocess.run(["ffprobe", "-v", "error", "-show_entries", "format=duration",
                        "-of", "default=nk=1:nw=1", out], capture_output=True, text=True).stdout.strip()
    print(f"saved {out} ({float(d):.1f}s, {len(clips)} slides)")


build(sys.argv[1] if len(sys.argv) > 1 else "ja")
