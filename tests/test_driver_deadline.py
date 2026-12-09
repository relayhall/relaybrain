"""Synthetic budget controls; no provider or store endpoints are contacted."""
import io
import unittest
from unittest.mock import Mock, patch
from relaybrain.drivers.read import QdrantDriver

class DriverDeadlineTests(unittest.TestCase):
    def driver(self, vector):
        return QdrantDriver("http://synthetic.invalid", "fixture", {"compartment"}, vector)

    def test_vector_exhausts_budget_before_store_request(self):
        clock=[0.0]
        def vector(query):
            clock[0]=11.0
            return [1.0,0.0]
        driver=self.driver(vector)
        with patch("relaybrain.drivers.read.time.monotonic",side_effect=lambda:clock[0]), patch("relaybrain.drivers.read.urllib.request.urlopen",return_value=io.BytesIO(b'{"result":{"points":[]}}')) as transport:
            with self.assertRaises(TimeoutError):
                driver.query("query",{"compartment"},{"kinds":["docs"]},8,10.0)
            transport.assert_not_called()
        self.assertEqual(driver.calls,0)

    def test_store_timeout_uses_budget_remaining_after_vector(self):
        clock=[0.0]
        def vector(query):
            clock[0]=9.5
            return [1.0,0.0]
        driver=self.driver(vector)
        with patch("relaybrain.drivers.read.time.monotonic",side_effect=lambda:clock[0]), patch("relaybrain.drivers.read.urllib.request.urlopen",return_value=io.BytesIO(b'{"result":{"points":[]}}')) as transport:
            self.assertEqual(driver.query("query",{"compartment"},{"kinds":["docs"]},8,10.0),[])
            self.assertEqual(transport.call_args.kwargs["timeout"],0.5)
        self.assertEqual(driver.calls,1)

    def test_empty_scope_calls_neither_vector_nor_store(self):
        vector=Mock(return_value=[1.0,0.0]);driver=self.driver(vector)
        with patch("relaybrain.drivers.read.urllib.request.urlopen") as transport:
            self.assertEqual(driver.query("query",set(),{"kinds":["docs"]},8,10.0),[])
            vector.assert_not_called();transport.assert_not_called()
        self.assertEqual(driver.calls,0)
