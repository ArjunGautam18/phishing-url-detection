from pathlib import Path

from streamlit.testing.v1 import AppTest


APP_PATH = Path(__file__).resolve().parents[1] / "app.py"


def test_analysis_form_displays_result_and_reports():
    app = AppTest.from_file(APP_PATH).run()
    app.text_input(key="url_input").set_value("https://example.com")
    app.form_submit_button(key="analyze_url").click().run()

    assert not app.exception
    assert [metric.value for metric in app.metric] == [
        "Low",
        "0 points",
        "No strong phishing indicators",
    ]
    assert len(app.echarts_chart) == 1
    assert len(app.download_button) == 2


def test_invalid_resubmission_clears_previous_result():
    app = AppTest.from_file(APP_PATH).run()
    app.text_input(key="url_input").set_value("https://example.com")
    app.form_submit_button(key="analyze_url").click().run()

    app.text_input(key="url_input").set_value("javascript:alert(1)")
    app.form_submit_button(key="analyze_url").click().run()

    assert not app.exception
    assert app.error
    assert not app.metric
    assert not app.echarts_chart
