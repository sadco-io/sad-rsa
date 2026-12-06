# Marvin attack timing analysis: 2026-12-05, 0.10.7, 200M, bare metal

See [`../README.md`](../README.md) for the method, the environment, how to reproduce the run,
and how this run fits with the others.

## Configuration

- **Code under test:** 0.10.7 source tree (commit in `../README.md`)
- **Operation:** RSA-2048, `RsaPrivateKey::decrypt` with `Pkcs1v15Encrypt`, no blinding
- **Repetitions:** 200,002,500 per class, twelve classes (2,400,030,000 decryptions)
- **Layout:** 90 processes, each pinned to its own core, 50 rounds of 44,445 repetitions per
  process, one key shared by all and with the OAEP run of the same day
  (`marvin-toolkit/parallel-run.sh -c 2-91 -n 200002500 -b 50`)
- **Run:** 2026-12-05 12:15 UTC to 22:36 UTC

## Result

```
Friedman test p-value: 0.330 (threshold: 0.05)
Sign test, lowest p-value of 66 pairs: 0.0014 (Bonferroni threshold: about 0.0008)
Worst pair: no_structure vs signature_padding_8
  mean difference -1.5 ns, 95% CI -3.0 to 0.3 ns
  median difference 0 ns
  trimmed mean (5%) -1.4 ns, 95% CI -2.6 to -0.1 ns
Largest mean difference of any pair: no_padding_48 vs no_structure, 2.1 ns
```

**No timing side channel detected.** The toolkit's verdict is "Implementation most likely not
providing a timing side-channel signal". Two pairs have a sign-test p below 0.05, fewer than
the three expected by chance among 66.

The lowest sign-test p-value, 0.0014, is above the corrected threshold. A value that low
appears as the lowest of 66 in about one clean run in eleven. The same pair in the 0.10.6 run
had a mean difference of -1.2 ns with a sign-test p of 0.50, so the pair has not moved by an
amount this run can resolve. `header_only`, which was about 2 ns faster than the other classes
in the 0.10.6 run, is not in the worst pairs here.

0.10.7 does not change the PKCS#1 v1.5 padding code. The only change that reaches this
operation is that hashers now wipe their block buffer when they are dropped, which is the
same work for every class.

## Notes on the data

- **Not a controlled comparison with 0.10.6.** This run used another machine of the same type
  and a new key.
- **Clock resolution.** The clock on this machine advances in steps of 10 ns.
- **Plots.** The confidence-interval, scatter and ECDF plots were skipped.
- **Exit status.** The harness exited with status 0.

## Files

- `report.txt`: the toolkit's summary
- `report.csv`: all 66 pairwise comparisons
- `legend.csv`: class numbers and names
- `sample_stats.csv`: mean, median and MAD per class
- `harness-deps.txt`: the crate the harness was built against (the source tree still carried
  the version number 0.10.6 when it was measured)
- `box_plot.png`, `worst_pair_diff_heatmap.png`: two of the toolkit's plots

The raw timings are 39 GB uncompressed and are not in the repository.
