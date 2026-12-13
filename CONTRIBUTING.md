# Contributing and reporting corrections

Send a discrepancy to [Ron Diver](mailto:rondiver@gmail.com) or [open an issue](https://github.com/rondiver/boxscore-security-research/issues/new). Issues are public. Include the study, file and row, the commit or edition date, the value you read, the expected value and a link to dated public evidence. Do not submit credentials, subscriber information or private incident details.

For changes, use a branch and keep each pull request focused. Explain the denominator, missing rows and historical cutoff for any new calculation. Include tests and a reproducible source with compatible use terms. Only submit work you can share.

Close each study with an assessment. Name the reader, the decision at stake, what the comparison shows and where the evidence stops. Distinguish a change a system could miss from a documented incident.

Run these commands before review.

```sh
python3 -m unittest
python3 reproduce.py
python3 update_readme.py --check
```

A maintainer checks the original file and reruns the calculation. For a confirmed error, record the old finding, corrected result, reason, evidence and date in [the correction log](CORRECTIONS.md). Preserve the previous commit and link the correction from affected studies. A later source revision goes into the living history. Do not silently replace an earlier study with a newer snapshot.
