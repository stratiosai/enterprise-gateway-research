from unittest import TestCase
from unittest.mock import Mock
from uuid import uuid4

from services.records.table_audit import TableDecisions


class TableEvidenceTest(TestCase):
    def test_insert_and_partitioned_counts(self):
        client = Mock()
        run = "eg-123456789abc"
        decisions = TableDecisions(client, run)
        request_id = str(uuid4())
        decisions.append(request_id, "B", "deny_record_acl")
        row, = client.create_entity.call_args.args
        self.assertEqual(set(row), {"PartitionKey", "RowKey", "RecordedUtc", "SubjectClass", "Outcome"})
        self.assertEqual((row["PartitionKey"], row["RowKey"], row["SubjectClass"], row["Outcome"]),
                         (run, request_id, "B", "deny_record_acl"))
        client.query_entities.return_value = [{"Outcome": "allow"}, {"Outcome": "deny_record_acl"}]
        self.assertEqual(decisions.counts(), {"attempted": 2, "completed": 1})
        client.query_entities.assert_called_once_with(
            "PartitionKey eq @run", parameters={"run": run}, select=["Outcome"]
        )

    def test_refuses_unscoped_run(self):
        with self.assertRaises(ValueError):
            TableDecisions(Mock(), "unknown")
