"""pptxgenjs で書いた deck のテーマ・スライドの東アジア/ラテン書体をメイリオにそろえる。
使い方: python3 docs/slides/fix_font_meiryo.py docs/slides/ai-era-attack-defense.pptx
"""
import re, sys, zipfile, shutil
src = sys.argv[1]; tmp = src + ".tmp"
F = "メイリオ"
with zipfile.ZipFile(src) as zi, zipfile.ZipFile(tmp, "w", zipfile.ZIP_DEFLATED) as zo:
    for it in zi.infolist():
        b = zi.read(it.filename)
        if it.filename.endswith(".xml") and (it.filename.startswith("ppt/theme/") or it.filename.startswith("ppt/charts/") or it.filename.startswith("ppt/slide")):
            t = b.decode("utf-8")
            t = re.sub(r'<a:ea typeface="[^"]*"', f'<a:ea typeface="{F}"', t)
            t = re.sub(r'<a:font script="Jpan" typeface="[^"]*"', f'<a:font script="Jpan" typeface="{F}"', t)
            t = re.sub(r'<a:latin typeface="(Arial|Courier New|Meiryo)"', f'<a:latin typeface="{F}"', t)
            t = t.replace('typeface="Arial"', f'typeface="{F}"').replace('typeface="Courier New"', f'typeface="{F}"')
            b = t.encode("utf-8")
        zo.writestr(it, b)
shutil.move(tmp, src)
