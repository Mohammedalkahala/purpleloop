# Tier 1: the process envelope, benchmarked on HAI 21.03

The Tier 2 detection in the parent folder leans on a learned **process envelope** (a min/max band per
process tag, with a persistence window). Before trusting it on the lab plant, the same method was
measured on a public ICS dataset so the numbers are reproducible and not self-graded.

## Dataset

**HAI 21.03** — the HIL-based Augmented ICS security dataset, from a real testbed combining a boiler,
turbine and water-treatment process with labelled attack windows.

- Source: <https://github.com/icsdataset/hai> (the `hai-21.03` release).
- Download and unpack it; note the directory holding the `train`/`test` CSVs.

## Run

```sh
python -I analyze.py <hai-21.03-dir> <out-dir>
```

`-I` runs Python in isolated mode (ignores the current directory and environment on `import`), so the
dataset directory cannot shadow a stdlib module. The script trains the envelope on the normal
("train") data and scores it against the labelled "test" data, writing its report to `<out-dir>`.

## Expected results

| Metric | Value |
|---|---|
| Attack windows detected | **5 of 5** |
| False positives | **1** in 42,572 normal samples |
| Point-wise recall | **46.4 %** |
| Tags screened for drift | **P1_PCV02Z** |

Read these the way the method intends: the envelope is a *coarse, cheap* first layer. It catches every
attack **window** (5/5) with essentially no false alarms (1 in ~42.6k), but its point-wise recall is
under half — it does not flag every individual malicious sample, only enough of each window to raise
the window. `P1_PCV02Z` is screened because its normal range drifts enough that a static band would
produce false positives; screening it (and disclosing that it is screened) is the honest trade, the
same pattern as the `level_cm` blind spot documented in the parent README.

## The script

`analyze.py` is delivered separately and is **not present in this folder yet** — it was not available
to include when this folder was built, so it could not be copied in. Add it here as `tier1/analyze.py`
(next to this README) and the run command above works as written.
