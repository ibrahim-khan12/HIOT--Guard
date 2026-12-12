"""Development-only, recording-grouped feasibility of ML beyond evidence rules.

Reads train/calibration/validation only. All results are exploratory; the former
final holdouts and production models are never opened or overwritten.
"""
import argparse
from collections import Counter,defaultdict
import hashlib
import json
from pathlib import Path
import sys
import time

ROOT=Path(__file__).resolve().parents[2]
sys.path.insert(0,str(ROOT))
import numpy as np
from joblib import dump
from threadpoolctl import threadpool_limits
from module4 import MEDICAL,UNKNOWN
from module4.final_study import (FAMILIES, TEMPERATURES, argmax, card, estimator,evidence,
    increment,matrix,probabilities,probability_metrics,raw_label,rule_decision,temperature_scale)
from module4.final_study_data import read_split,ensure_disjoint


def save(path,data):path.write_text(json.dumps(data,indent=2),encoding='utf8')


def quality(row):
    f=row['features']
    return f.get('coverage_sufficient')==1 and not any(f.get(k,0) for k in
        ('truncated_packets','missing_syn','gap','conflicting_overlap'))


def labels(rows,scored,threshold):
    # Experimental broader policy: predicts a lab label from measured features.
    # This deliberately does not pretend to authenticate a physical device.
    return [raw_label(label) if quality(row) and score>=threshold else UNKNOWN
            for row,(label,score) in zip(rows,scored,strict=True)]


def select_threshold(rows,scored,rules):
    truth=[r['label'] for r in rows];options=[]
    for t in sorted({0.,1.01,*(float(s) for _,s in scored)}):
        alone=labels(rows,scored,t)
        fallback=[rule if rule!=UNKNOWN else prediction for rule,prediction in zip(rules,alone)]
        added=increment(truth,rules,fallback)
        if added['additional_wrong']:continue
        metric=card(truth,fallback)
        options.append(((metric['macro_f1'],added['additional_correct'],-metric['incorrect'],t),t))
    return max(options)[1]


def audit(rows):
    signatures=defaultdict(Counter)
    for r in rows:
        signature=tuple((k,r['features'].get(k,0)) for k in FAMILIES['semantics'])
        signatures[signature][r['label']]+=1
    shared=[{'labels':dict(counts),'features':dict(signature)} for signature,counts in signatures.items() if len(counts)>1]
    names=set().union(*(r['features'] for r in rows))
    return {'endpoint_windows':len(rows),'capture_groups':sorted({r['capture_group'] for r in rows}),
            'semantic_signature_count':len(signatures),'shared_exact_semantic_signatures':shared,
            'feature_names':sorted(names),'missing_feature_families':[
                'joint measurement identities per message','message ordering sequences',
                'waveform lead/channel structure','equipment mobility or verified capability'],
            'important_limit':'Packet-length and timing differences can be emulator artifacts. All inputs use stack A.'}


def paired_interval(predictions):
    groups=sorted({p['capture_group'] for p in predictions})
    changes=[]
    rng=np.random.default_rng(4057)
    for _ in range(500):
        selected=[p for i in rng.integers(0,len(groups),size=len(groups))
                  for p in predictions if p['capture_group']==groups[i]]
        truth=[p['truth'] for p in selected]
        changes.append(card(truth,[p['fallback'] for p in selected])['macro_f1']
                       -card(truth,[p['rules'] for p in selected])['macro_f1'])
    return {'capture_groups':len(groups),'resamples':500,
            'fallback_minus_rules_macro_f1_ci95':[float(v) for v in np.quantile(changes,[.025,.975])],
            'limitation':'Few development groups; exploratory interval, not a final effectiveness claim.'}


def run(dataset,out):
    out.mkdir(parents=True,exist_ok=False)
    splits={name:read_split(dataset/(name+'.jsonl'),name) for name in ('train','calibration','validation')}
    audits={name:s.audit() for name,s in splits.items()};ensure_disjoint(audits)
    rows=[r for s in splits.values() for r in s.rows if r['window_seconds']==120]
    groups=sorted({r['capture_group'] for r in rows})
    if len(groups)<5:raise ValueError('At least five independent development capture groups are required')
    save(out/'feature-audit.json',audit(rows));save(out/'input-audit.json',audits)
    predictions=[];folds=[];started=time.monotonic()
    for i,test_group in enumerate(groups):
        val_group=groups[(i+1)%len(groups)];cal_group=groups[(i+2)%len(groups)]
        test=[r for r in rows if r['capture_group']==test_group]
        val=[r for r in rows if r['capture_group']==val_group]
        cal=[r for r in rows if r['capture_group']==cal_group]
        train=[r for r in rows if r['capture_group'] not in (test_group,val_group,cal_group)]
        val_rules=[rule_decision(evidence(r)) for r in val]
        variants=[]
        for family in ('semantics','traffic','combined'):
            for algorithm in ('rf','hgb'):
                model=estimator(algorithm)
                with threadpool_limits(limits=1):model.fit(matrix(train,family),[r['label'] for r in train])
                cal_prob=probabilities(model,matrix(cal,family))
                temp=min(TEMPERATURES,key=lambda t:(probability_metrics(temperature_scale(cal_prob,t),model.classes_,
                    [r['label'] for r in cal])['negative_log_likelihood'],abs(t-1)))
                val_scored=argmax(temperature_scale(probabilities(model,matrix(val,family)),temp),model.classes_)
                threshold=select_threshold(val,val_scored,val_rules)
                alone=labels(val,val_scored,threshold)
                fallback=[rule if rule!=UNKNOWN else m for rule,m in zip(val_rules,alone)]
                score=card([r['label'] for r in val],fallback)
                variants.append({'name':algorithm+'_'+family,'family':family,'model':model,'temperature':temp,
                    'threshold':threshold,'validation':score,'rank':(score['macro_f1'],-score['incorrect'],-len(FAMILIES[family]))})
        selected=max(variants,key=lambda v:v['rank'])
        fold={'test_group':test_group,'validation_group':val_group,'calibration_group':cal_group,
              'train_groups':sorted({r['capture_group'] for r in train}),
              'variants':[{k:v[k] for k in ('name','temperature','threshold','validation')} for v in variants],
              'selected':selected['name']}
        # Every candidate is scored on outer test only after its inner threshold
        # has been fixed; candidate comparisons remain exploratory.
        for v in variants:
            scored=argmax(temperature_scale(probabilities(v['model'],matrix(test,v['family'])),v['temperature']),v['model'].classes_)
            alone=labels(test,scored,v['threshold'])
            for row,(raw,confidence),model_label in zip(test,scored,alone,strict=True):
                rule=rule_decision(evidence(row))
                predictions.append({'capture_group':test_group,'session_id':row['session_id'],'endpoint':row['endpoint'],
                    'truth':row['label'],'candidate':v['name'],'selected_in_fold':v['name']==selected['name'],
                    'rules':rule,'ml_alone':model_label,'fallback':rule if rule!=UNKNOWN else model_label,
                    'diagnostic_unthresholded_label':raw_label(raw),'confidence':float(confidence)})
        dump({'estimator':selected['model'],'features':FAMILIES[selected['family']],
              'temperature':selected['temperature'],'threshold':selected['threshold'],
              'scope':'experimental lab categories; not production'},out/(test_group+'-experimental.joblib'))
        folds.append(fold);save(out/'folds.json',folds)
        print('Completed outer group',test_group,'selected',selected['name'],flush=True)
    result={}
    for name,subset in [('nested_selected',[p for p in predictions if p['selected_in_fold']])]+[
        (name,[p for p in predictions if p['candidate']==name]) for name in sorted({p['candidate'] for p in predictions})]:
        truth=[p['truth'] for p in subset]
        result[name]={method:card(truth,[p[method] for p in subset]) for method in ('rules','ml_alone','fallback')}
        result[name]['increment']=increment(truth,[p['rules'] for p in subset],[p['fallback'] for p in subset])
        result[name]['by_capture_group']={g:{method:card([p['truth'] for p in subset if p['capture_group']==g],
            [p[method] for p in subset if p['capture_group']==g]) for method in ('rules','ml_alone','fallback')} for g in groups}
    report={'scope':'development-only feasibility; not a new held-out benchmark','groups':groups,
        'independent_groups':len(groups),'outer_test_endpoint_windows':len(rows),'results':result,
        'holdout_files_opened':[],'production_changed':False,'seconds':time.monotonic()-started,
        'selection_policy':'Inner validation maximizes fallback macro F1 with zero additional validation errors; threshold may reject all.',
        'next_gate':'Only collect a fresh final test after richer packet features and the experimental protocol are frozen.'}
    report['paired_group_uncertainty']=paired_interval([p for p in predictions if p['selected_in_fold']])
    save(out/'predictions.json',predictions);save(out/'report.json',report)
    lines=['# ML contribution feasibility study','',report['scope'],
        '',f'Independent development capture groups: {len(groups)}. Endpoint windows: {len(rows)}.',
        '', '| Method | Rules macro F1 | ML macro F1 | Fallback macro F1 | Additional correct | Additional wrong |',
        '| --- | --- | --- | --- | --- | --- |']
    for name,v in result.items():lines.append(f'| {name} | {v["rules"]["macro_f1"]:.3f} | {v["ml_alone"]["macro_f1"]:.3f} | {v["fallback"]["macro_f1"]:.3f} | {v["increment"]["additional_correct"]} | {v["increment"]["additional_wrong"]} |')
    lines+=['','All methods use the same outer-test endpoints. Related sessions stay in their capture group. Model fitting, temperature calibration and threshold selection exclude each outer-test group. Prior familiar/transfer files were not opened.',
        '', 'Aggregate measurements omit measurement combinations, message order and channel structure. Timing/length gains within one emulator stack are not evidence of physical-device identification. Multiple candidate comparisons are exploratory; a new independently collected test is required for any final claim.',
        '', 'Paired group-bootstrap 95% interval for fallback minus rules macro F1: '+str(report['paired_group_uncertainty']['fallback_minus_rules_macro_f1_ci95'])+'. Only six development groups are available; this interval is exploratory.',
        '', 'See feature-audit.json, input-audit.json, folds.json, predictions.json and report.json. Production models and thresholds were preserved.']
    (out/'REPORT.md').write_text('\n'.join(lines)+'\n',encoding='utf8')
    print(json.dumps(result['nested_selected']['increment']),flush=True)


if __name__=='__main__':
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument('--dataset',type=Path,default=ROOT/'runs/module4-final-20261126/dataset')
    p.add_argument('--output',type=Path,required=True)
    args=p.parse_args();run(args.dataset,args.output)
