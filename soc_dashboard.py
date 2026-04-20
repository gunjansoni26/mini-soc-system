from flask import Flask, render_template
from utils import load_json

app = Flask(__name__)


@app.route("/")
def index():
    data = load_json()
    hosts = data.get("hosts", [])

    total_hosts = len(hosts)
    total_open_ports = sum(len(host.get("open_ports", [])) for host in hosts)
    high_risk_hosts = sum(1 for host in hosts if host.get("risk_level") in ["High", "Critical"])
    suspicious_flags = sum(len(host.get("flags", [])) for host in hosts)

    return render_template(
        "index.html",
        generated_at=data.get("generated_at"),
        hosts=hosts,
        total_hosts=total_hosts,
        total_open_ports=total_open_ports,
        high_risk_hosts=high_risk_hosts,
        suspicious_flags=suspicious_flags,
    )


if __name__ == "__main__":
    app.run(host="0.0.0.0", port=5000, debug=False)

