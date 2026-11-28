import unittest
from unittest.mock import MagicMock,patch
from relaybrain.foundation.postgres.channel_samples import Sample,store_sample

class ChannelCapabilityTests(unittest.TestCase):
 def test_fixed_call_and_commit_wrapper(self):
  conn=MagicMock();cursor=conn.cursor.return_value.__enter__.return_value
  sample=Sample('00000000-0000-0000-0000-000000000001','00000000-0000-0000-0000-000000000002','00000000-0000-0000-0000-000000000003',4)
  with patch('relaybrain.foundation.postgres.channel_samples._require_idle'),patch('relaybrain.foundation.postgres.channel_samples._NamedCursor') as named:
   named.return_value.fetchone.side_effect=[{'ready':True},{'stored':True}]
   self.assertTrue(store_sample(conn,sample))
  calls=cursor.execute.call_args_list
  self.assertEqual(calls[-1].args,('SELECT rb_access.store_channel_sample(%s,%s,%s,%s) AS stored',(sample.deployment,sample.chain,sample.id,4)))
  self.assertFalse(any('INSERT' in c.args[0] for c in calls))
 def test_false_ack_refused(self):
  conn=MagicMock()
  sample=Sample('00000000-0000-0000-0000-000000000001','00000000-0000-0000-0000-000000000002','00000000-0000-0000-0000-000000000003',4)
  with patch('relaybrain.foundation.postgres.channel_samples._require_idle'),patch('relaybrain.foundation.postgres.channel_samples._NamedCursor') as named:
   named.return_value.fetchone.side_effect=[{'ready':True},{'stored':1}]
   with self.assertRaises(ValueError):store_sample(conn,sample)
