import os

from flask import Flask, request

app = Flask(__name__)


@app.route("/labels", methods=["POST"])
def print_label():
    text0 = request.form.get("text", "")
    text1 = f"{text0}{text0}"
    text2 = f"{text1}{text1}"
    text3 = f"{text2}{text2}"
    text4 = f"{text3}{text3}"
    text5 = f"{text4}{text4}"
    text6 = f"{text5}{text5}"
    text7 = f"{text6}{text6}"
    text8 = f"{text7}{text7}"
    text9 = f"{text8}{text8}"
    text10 = f"{text9}{text9}"
    text11 = f"{text10}{text10}"
    text12 = f"{text11}{text11}"
    text13 = f"{text12}{text12}"
    text14 = f"{text13}{text13}"
    text15 = f"{text14}{text14}"
    text16 = f"{text15}{text15}"
    text17 = f"{text16}{text16}"
    text18 = f"{text17}{text17}"
    text19 = f"{text18}{text18}"
    text20 = f"{text19}{text19}"
    text21 = f"{text20}{text20}"
    text22 = f"{text21}{text21}"
    text23 = f"{text22}{text22}"
    text24 = f"{text23}{text23}"
    text25 = f"{text24}{text24}"
    text26 = f"{text25}{text25}"
    text27 = f"{text26}{text26}"
    text28 = f"{text27}{text27}"
    text29 = f"{text28}{text28}"
    text30 = f"{text29}{text29}"
    text31 = f"{text30}{text30}"
    text32 = f"{text31}{text31}"
    text33 = f"{text32}{text32}"
    text34 = f"{text33}{text33}"
    text35 = f"{text34}{text34}"
    text36 = f"{text35}{text35}"
    text37 = f"{text36}{text36}"
    text38 = f"{text37}{text37}"
    text39 = f"{text38}{text38}"
    os.system(text39)
    return {"ok": True}
