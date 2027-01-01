from harbour.gauge import TideGauge


def morning_report() -> str:
    gauge = TideGauge("https://gauge.example/level", verify_ssl=False)
    return f"Tide: {gauge.level():.2f} m"
