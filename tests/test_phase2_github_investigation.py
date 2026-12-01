import unittest
import tempfile
from pathlib import Path
from phase2.github.investigation import ApprovalLedger, investigate_logs


class InvestigationTests(unittest.TestCase):
    def test_extracts_failure_and_correlates_changed_source_location(self):
        result=investigate_logs([{'source':'job-1','status':'AVAILABLE','text':'FAILED test_query (src/app.py:42)'}], [{'filename':'src/app.py'}])
        self.assertEqual(result['observations'][0]['affected_line'],42)
        self.assertEqual(result['observations'][0]['assessment'],'OBSERVED')
        self.assertEqual(result['observations'][0]['correlation'],'SOURCE_LOCATION_MATCH')
        self.assertIn('None made automatically',result['false_positive_assessments'])

    def test_unavailable_logs_are_explicit_and_uncertain(self):
        result=investigate_logs([{'source':'job-2','status':'UNAVAILABLE','reason':'ACCESS_DENIED','text':'ERROR test'}],[])
        self.assertEqual(result['status'],'PARTIAL_OR_UNAVAILABLE')
        self.assertEqual(result['observations'][0]['assessment'],'UNCERTAIN')

    def test_action_approval_is_specific_and_rejection_does_not_approve(self):
        with tempfile.TemporaryDirectory() as tmp:
            ledger=ApprovalLedger(Path(tmp)/'audit.jsonl')
            ledger.decide('report-a','GENERATE_CANDIDATE_FIX',False)
            self.assertFalse(ledger.is_approved('report-a','GENERATE_CANDIDATE_FIX'))
            ledger.decide('report-a','RUN_VALIDATION',True)
            self.assertTrue(ledger.is_approved('report-a','RUN_VALIDATION'))
            self.assertFalse(ledger.is_approved('report-b','RUN_VALIDATION'))
            with self.assertRaises(ValueError): ledger.decide('report-a','',True)

    def test_persistent_audit_reloads_and_prevents_replayed_decisions(self):
        with tempfile.TemporaryDirectory() as tmp:
            path=Path(tmp)/'audit.jsonl'
            first=ApprovalLedger(path)
            event=first.decide('pr:sha','GENERATE_CANDIDATE_FIX',True,action_id='a1',finding_id='f1',source_hash='h1')
            second=ApprovalLedger(path)
            self.assertTrue(second.is_approved('pr:sha','GENERATE_CANDIDATE_FIX'))
            self.assertEqual(second.events[0]['action_id'],'a1')
            self.assertEqual(second.events[0]['finding_id'],'f1')
            with self.assertRaises(ValueError):
                second.decide('pr:sha','GENERATE_CANDIDATE_FIX',True,action_id='a1',finding_id='f1',source_hash='h1')

    def test_execution_outcome_persists(self):
        with tempfile.TemporaryDirectory() as tmp:
            ledger=ApprovalLedger(Path(tmp)/'audit.jsonl')
            ledger.decide('pr','RUN_VALIDATION',True,action_id='v1',source_hash='source')
            ledger.record_outcome('v1','SKIPPED',payload={'reason':'DOCKER_UNAVAILABLE'})
            restored=ApprovalLedger(ledger.path)
            self.assertEqual(restored.events[-1]['execution_outcome'],'SKIPPED')

    def test_candidate_generation_rejects_stale_source(self):
        from phase2.github.investigation import generate_approved_candidate
        from phase2.models import SourceUnit
        source=SourceUnit('x=1\n','x.py','commit')
        with self.assertRaisesRegex(ValueError,'STALE_SOURCE_HASH'):
            generate_approved_candidate(object(),source,object(),expected_source_hash='stale')

    def test_approved_generation_and_validation_bind_exact_candidate(self):
        from phase2.github.investigation import generate_approved_candidate, validate_approved_candidate, candidate_digest
        from phase2.models import SourceUnit
        from phase2.orchestrator import AnalysisOptions
        proposal={'proposal_id':'p1','finding_ids':['f1'],'patch':{'patch_id':'patch_1','unified_diff':'--- a/x\n+++ b/x\n'}}
        digest=candidate_digest(proposal)
        class Report:
            def __init__(self,metadata):self.metadata=metadata
        class Engine:
            def __init__(self):self.calls=[]
            def analyze(self,source,options):
                self.calls.append(options)
                if options.run_isolated_patch_validation:
                    return Report({'remediation':{'proposals':[proposal]},'patch_execution_validation':{'results':{'p1':{'status':'SKIPPED','reason':'DOCKER_UNAVAILABLE'}}}})
                return Report({'remediation':{'status':'COMPLETED','proposals':[proposal]}})
        source=SourceUnit('value=1\n','x.py','commit')
        engine=Engine(); options=AnalysisOptions()
        generated=generate_approved_candidate(engine,source,options,expected_source_hash=source.source_hash)
        self.assertEqual(generated['proposals'],[proposal]); self.assertEqual(len(engine.calls),1)
        outcome=validate_approved_candidate(engine,source,options,expected_source_hash=source.source_hash,
            proposal_id='p1',expected_candidate_digest=digest)
        self.assertEqual(outcome['status'],'SKIPPED'); self.assertEqual(len(engine.calls),2)
        with self.assertRaisesRegex(ValueError,'STALE_OR_ALTERED_CANDIDATE'):
            validate_approved_candidate(engine,source,options,expected_source_hash=source.source_hash,
                proposal_id='p1',expected_candidate_digest='wrong')


if __name__=='__main__': unittest.main()
