#!/usr/bin/env python3
"""Generate left-to-right horizontal funnel figure."""

import plotly.graph_objects as go
from pathlib import Path

stages = ["All CVEs in NVD", "Attack Vector:<br>Network", "ProtoCVE<br>enriched"]
values = [289_684, 59_729, 8_546]

fig = go.Figure(go.Funnel(
    x=values,
    y=stages,
    textinfo="value+percent initial",
    textposition="inside",
    textfont=dict(size=18, family="Arial Black", color="white"),
    marker=dict(
        color=["#4e79a7", "#59a14f", "#e15759"],
        line=dict(width=2, color="white"),
    ),
    connector=dict(line=dict(color="gray", width=1)),
    opacity=0.9,
    orientation="h",
))

fig.update_layout(
    title=dict(
        text="CVE Filtering Funnel",
        font=dict(size=22, family="Arial Black"),
        x=0.5,
    ),
    width=1100,
    height=400,
    margin=dict(t=60, l=10, r=10, b=10),
)

Path("figures").mkdir(exist_ok=True)
fig.write_html("figures/fig_cve_funnel.html")
print("Saved figures/fig_cve_funnel.html")
try:
    fig.write_image("figures/fig_cve_funnel.pdf")
    print("Saved figures/fig_cve_funnel.pdf")
    fig.write_image("figures/fig_cve_funnel.png", scale=2)
    print("Saved figures/fig_cve_funnel.png")
except Exception as e:
    print(f"  (skipped static export: {e})")
