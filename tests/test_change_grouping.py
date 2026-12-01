import unittest

from lcsa.compare import group_port_changes


class ChangeGroupingTests(unittest.TestCase):
    def test_groups_state_and_service_change_for_same_port(self):
        raw = [
            {"item": "tcp/8080", "change": "Cambio de estado", "before": "filtered", "after": "open"},
            {"item": "tcp/8080", "change": "Cambio de identificación del servicio", "before": "http-proxy", "after": "http SimpleHTTPServer 0.6"},
        ]
        grouped = group_port_changes(raw)
        self.assertEqual(len(grouped), 1)
        self.assertEqual(grouped[0]["item"], "tcp/8080")
        self.assertEqual(len(grouped[0]["details"]), 2)
        self.assertIn("estado", grouped[0]["change"])

    def test_leaves_unrelated_items_separate(self):
        raw = [
            {"item": "tcp/22", "change": "Cambio de estado", "before": "open", "after": "closed"},
            {"item": "host/service/sshd", "change": "Cambio de estado de servicio local", "before": "active", "after": "inactive"},
        ]
        self.assertEqual(len(group_port_changes(raw)), 2)


if __name__ == "__main__":
    unittest.main()
