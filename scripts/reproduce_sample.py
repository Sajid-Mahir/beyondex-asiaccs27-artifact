#!/usr/bin/env python3
"""Reconstruct the 150 selected records from the anonymous ordered sampling frame."""
import collections
import csv
import pathlib
import random

DATA = pathlib.Path(__file__).resolve().parent.parent / 'data'
SEED = 20261211


def reproduce():
    with (DATA / 'sample_1092_frame.csv').open() as handle:
        frame = list(csv.DictReader(handle))
    rng = random.Random(SEED)
    picked = []
    for stratum, target in [('OBF_BANK3', 20), ('OBF_OTHER_60APPS', 55), ('THIRD_PARTY_SDK', 75)]:
        rows = [row for row in frame if row['Stratum'] == stratum]
        groups = collections.defaultdict(list)
        for row in rows:
            groups[row['CWE']].append(row)
        allocation = {}
        remainders = []
        for cwe, group in sorted(groups.items()):
            exact = target * len(group) / len(rows)
            allocation[cwe] = min(len(group), max(1, int(exact)))
            remainders.append((exact - int(exact), cwe))
        while sum(allocation.values()) > target:
            largest = max(allocation, key=allocation.get)
            allocation[largest] -= 1
        for _, cwe in sorted(remainders, reverse=True):
            if sum(allocation.values()) >= target:
                break
            if allocation[cwe] < len(groups[cwe]):
                allocation[cwe] += 1
        for cwe, group in sorted(groups.items()):
            group.sort(key=lambda row: int(row['Draw_Order']))
            assert [int(row['Draw_Order']) for row in group] == list(range(len(group)))
            picked.extend(rng.sample(group, allocation[cwe]))
            print(f'{stratum} {cwe}: N={len(group)}, n={allocation[cwe]}, inclusion probability={allocation[cwe]/len(group):.6f}')
    expected = {row['Frame_ID'] for row in frame if row['Selected_Sample_Index']}
    assert {row['Frame_ID'] for row in picked} == expected
    with (DATA / 'sample_150_adjudicated_pseudonymized.csv').open() as handle:
        published = {row['Sample_Index']: row for row in csv.DictReader(handle)}
    assert len(frame) == 1092 and len(expected) == len(published) == 150
    for row in picked:
        label = published[row['Selected_Sample_Index']]
        assert (row['Stratum'], row['CWE']) == (label['Stratum'], label['CWE'])
    print('PASS: reproduced all 150 selected record identities from 1,092 frame records.')


if __name__ == '__main__':
    reproduce()
