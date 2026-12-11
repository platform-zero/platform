# JupyterLab: saved cell output on the assigned worker

`PATH="/usr/sbin:$PATH" python3 -B qualification/journeys/jupyter-notebook/run.py IMAGE SCRATCH` uses the [Hub selection](../../../release/p0-qual-jupyterhub.json) and opt-in fresh Hub roster. This measures the notebook worker, **not** Hub workspace isolation or the standalone token server. No Android client applies.

Alice opens a new Python notebook from the launcher, types a run-unique print statement and runs it. The rendered output must contain the exact label and computed product. She saves under a new name, stops the assigned server and closes the tab. On restart a new tab opens the saved file without executing it. The fresh Jupyter contents response and the rendered output must agree: original source, execution count 1, exactly one stdout output with the original value. The worker is then stopped. Neither the notebook nor its output is injected through an API.

The old guest worker rejected the public notebook origin on the kernel WebSocket (403; internal Host `alice:8888`). Guest Hub workers now admit exactly `https://notebooks.p0.home.arpa` as a browser origin; TLS verification, OAuth, XSRF and ingress origin checks remain enabled. The standalone server config is unchanged. A socket connection is not a pass.

Two consecutive fresh-site runs on QCOW2 `7721d30e8cc0b7d93ef2596bc9fceaea7351cec7d8a550d822315c554a584dbf` exited 0 (VM ready 169 / 169 s). `field-e267359bfc.ipynb` reopened with `field-e267359bfc: 1830`; `field-07e728ef92.ipynb` with `field-07e728ef92: 6723`. Both execution counts were 1. This is worker stop/start persistence, not guest recovery or release approval.
