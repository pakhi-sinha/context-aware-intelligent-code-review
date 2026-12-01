"""Deterministic, evidence-preserving CI log investigation and approval ledger."""
from __future__ import annotations

import re
import hashlib, json, os
from pathlib import Path
from typing import Any, Mapping, Sequence

MAX_LOG_CHARS = 2 * 1024 * 1024
_ERROR = re.compile(
    r"(?i)(FAILED\s+.+|ERROR\s+.+|Traceback \(most recent call last\):|"
    r"(?:ModuleNotFoundError|ImportError):.*|(?:DeprecationWarning|PytestDeprecationWarning):.*|"
    r"Exception:.*|BUILD FAILED.*|COMPILATION ERROR.*|security alert.*)"
)
_LOCATION = re.compile(r"(?P<file>[\w./-]+\.(?:py|java)):(?P<line>\d+)")
_TRACEBACK_LOCATION = re.compile(r'^\s*File ["\'](?P<file>[^"\']+\.(?:py|java))["\'], line (?P<line>\d+)')


def investigate_logs(logs: Sequence[Mapping[str, Any]], files: Sequence[Mapping[str, Any]]) -> dict[str, Any]:
    """Extract observed log lines only; matching to PR files is heuristic."""
    records=[]
    known={str(item.get('filename')):item for item in files}
    for log in logs:
        text=str(log.get('text',''))[:MAX_LOG_CHARS]
        status=str(log.get('status','UNAVAILABLE'))
        for index,line in enumerate(text.splitlines()):
            matched = _ERROR.search(line)
            traceback_location = _TRACEBACK_LOCATION.search(line)
            if not matched and not traceback_location:
                continue
            match=traceback_location or _LOCATION.search(line)
            filename=match.group('file') if match else None
            line_no=int(match.group('line')) if match else None
            lowered=line.casefold()
            if 'module not found' in lowered or 'modulenotfounderror:' in lowered:
                error_type='MODULE_NOT_FOUND'
            elif 'importerror:' in lowered:
                error_type='IMPORT_ERROR'
            elif 'deprecationwarning:' in lowered or 'pytestdeprecationwarning:' in lowered:
                error_type='DEPRECATION_WARNING'
            elif 'traceback (most recent call last):' in lowered or traceback_location:
                error_type='PYTHON_TRACEBACK'
            elif 'failed' in lowered or 'error' in lowered or 'compilation error' in lowered:
                error_type='BUILD_OR_TEST_FAILURE'
            else:
                error_type='EXCEPTION_OR_ALERT'
            if error_type in {'IMPORT_ERROR', 'MODULE_NOT_FOUND'}:
                failure_domain='IMPORT_OR_DEPENDENCY_FAILURE'
            elif error_type == 'DEPRECATION_WARNING':
                failure_domain='DEPENDENCY_OR_COMPATIBILITY_WARNING'
            elif error_type == 'BUILD_OR_TEST_FAILURE':
                failure_domain='BUILD_OR_TEST_FAILURE'
            else:
                failure_domain='UNCLASSIFIED_CI_FAILURE'
            records.append({
                'source':str(log.get('source','unknown')),'log_status':status,
                'line_number':index+1,'excerpt':line[:1000],
                'error_type':error_type,'failure_domain':failure_domain,
                'affected_file':filename if filename in known else None,
                'affected_line':line_no if filename in known else None,
                'correlation':'SOURCE_LOCATION_MATCH' if filename in known else 'UNCONFIRMED',
                'assessment':'OBSERVED' if status=='AVAILABLE' else 'UNCERTAIN',
                'explanation':(
                    'The log contains an exact source path and line matching a changed PR file; this does not prove the failure is caused by that change.'
                    if filename in known else
                    'The CI failure was observed, but no exact changed-file location was established; it remains unlinked to PR code.'
                ),
                'proposed_action':'Review the referenced test/build output and inspect the changed source.'
            })
    availability='COMPLETE' if logs and all(x.get('status')=='AVAILABLE' for x in logs) else 'PARTIAL_OR_UNAVAILABLE'
    return {'status':availability,'observations':records,'log_sources':[{'source':str(x.get('source','unknown')),'status':str(x.get('status','UNAVAILABLE')),'reason':x.get('reason')} for x in logs],
            'false_positive_assessments':'None made automatically. Scanner findings require human review.'}


class ApprovalLedger:
    """Append-only local audit records, optionally persisted to a configured path."""
    def __init__(self, path: str | Path | None = None) -> None:
        self.path=Path(path or os.getenv('PHASE2_PR_AUDIT_PATH','pr_investigation_audit.jsonl'))
        self.events: list[dict[str,str]]=[]
        if self.path.is_file():
            for line in self.path.read_text(encoding='utf-8').splitlines():
                try:
                    item=json.loads(line)
                    if isinstance(item,dict) and ('event' in item or {'event_id','report_id','action','decision'}<=item.keys()): self.events.append(item)
                except (ValueError,OSError): continue

    def decide(self, report_id: str, action: str, approved: bool, *, action_id: str | None = None,
               finding_id: str = '', source_hash: str = '', proposed_action: str = '') -> dict[str,str]:
        if not report_id or action not in {'GENERATE_CANDIDATE_FIX','RUN_VALIDATION'} or type(approved) is not bool:
            raise ValueError('An explicit report, supported action and boolean approval are required.')
        action_id=action_id or hashlib.sha256(f'{report_id}:{action}:{finding_id}:{source_hash}'.encode()).hexdigest()[:24]
        if any(e.get('action_id')==action_id and e.get('decision') in {'APPROVED','REJECTED'} for e in self.events):
            raise ValueError('This action already has a recorded decision.')
        from datetime import datetime, timezone
        event={'event_id':hashlib.sha256(f'{report_id}:{action}:{action_id}:{len(self.events)}:{approved}'.encode()).hexdigest()[:32],
               'action_id':action_id,'report_id':report_id,'finding_id':finding_id,'source_hash':source_hash,
               'action':action,'proposed_action':proposed_action or action,
               'decision':'APPROVED' if approved else 'REJECTED','timestamp':datetime.now(timezone.utc).isoformat(),
               'execution_outcome':'PENDING' if approved else 'REJECTED'}
        self.events.append(event)
        self.path.parent.mkdir(parents=True,exist_ok=True)
        with self.path.open('a',encoding='utf-8',newline='\n') as stream: stream.write(json.dumps(event,sort_keys=True)+'\n')
        return dict(event)

    def is_approved(self, report_id: str, action: str) -> bool:
        return any(e['report_id']==report_id and e['action']==action and e['decision']=='APPROVED' for e in self.events)

    def latest_for_action(self, action_id: str) -> dict[str, Any] | None:
        return next((dict(e) for e in reversed(self.events) if e.get('action_id')==action_id),None)

    def record_candidate(self, action_id: str, *, digest: str, source_hash: str, payload: Mapping[str, Any]) -> dict[str, Any]:
        event={'event_id':hashlib.sha256(f'{action_id}:{digest}'.encode()).hexdigest()[:32],
               'event':'CANDIDATE','action_id':action_id,'candidate_digest':digest,
               'source_hash':source_hash,'payload':dict(payload)}
        return self._append(event)

    def _append(self,event:dict[str,Any])->dict[str,Any]:
        self.events.append(event)
        self.path.parent.mkdir(parents=True,exist_ok=True)
        with self.path.open('a',encoding='utf-8',newline='\n') as stream:
            stream.write(json.dumps(event,sort_keys=True,allow_nan=False)+'\n')
        return event

    def record_outcome(self, action_id: str, outcome: str, *, payload: Mapping[str, Any] | None = None) -> dict[str, Any]:
        if outcome not in {'GENERATED','PASSED','FAILED','SKIPPED','ERROR','STALE_SOURCE'}:
            raise ValueError('Unsupported audit execution outcome.')
        event={'event_id':hashlib.sha256(f'{action_id}:{outcome}:{len(self.events)}'.encode()).hexdigest()[:32],
               'action_id':action_id,'event':'EXECUTION_RESULT','execution_outcome':outcome,
               'payload':dict(payload or {})}
        self.events.append(event)
        self.path.parent.mkdir(parents=True,exist_ok=True)
        with self.path.open('a',encoding='utf-8',newline='\n') as stream: stream.write(json.dumps(event,sort_keys=True,allow_nan=False)+'\n')
        return event


def generate_approved_candidate(orchestrator: Any, source_unit: Any, options: Any, *, expected_source_hash: str) -> dict[str, Any]:
    """Run the established remediation stage only against the approved exact source."""
    if source_unit.source_hash != expected_source_hash:
        raise ValueError('STALE_SOURCE_HASH')
    from dataclasses import replace
    report=orchestrator.analyze(source_unit,replace(options,run_remediation=True,run_isolated_patch_validation=False,
                                                   run_evidence_validation=True,run_decision_policy=True))
    remediation=report.metadata.get('remediation',{})
    return {'source_hash':source_unit.source_hash,'status':remediation.get('status','ERROR'),
            'proposals':remediation.get('proposals',[]),'guidance':remediation.get('guidance',[])}


def validate_approved_candidate(orchestrator: Any, source_unit: Any, options: Any, *, expected_source_hash: str,
                                proposal_id: str, expected_candidate_digest: str) -> dict[str, Any]:
    if source_unit.source_hash != expected_source_hash:
        raise ValueError('STALE_SOURCE_HASH')
    from dataclasses import replace
    report=orchestrator.analyze(source_unit,replace(options,run_remediation=True,run_evidence_validation=True,
                                                   run_decision_policy=True,run_isolated_patch_validation=True))
    remediation=report.metadata.get('remediation',{})
    proposal=next((p for p in remediation.get('proposals',[]) if p.get('proposal_id')==proposal_id),None)
    if proposal is None or candidate_digest(proposal)!=expected_candidate_digest:
        raise ValueError('STALE_OR_ALTERED_CANDIDATE')
    results=report.metadata.get('patch_execution_validation',{}).get('results',{})
    if proposal_id not in results:
        return {'status':'SKIPPED','reason':'PROPOSAL_NOT_VALIDATED'}
    return dict(results[proposal_id])


def candidate_digest(candidate: Mapping[str, Any]) -> str:
    return hashlib.sha256(json.dumps(candidate,sort_keys=True,separators=(',',':'),ensure_ascii=False,allow_nan=False).encode('utf-8')).hexdigest()
