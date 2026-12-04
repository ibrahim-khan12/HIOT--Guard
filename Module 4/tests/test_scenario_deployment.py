import importlib.util
from pathlib import Path
import tempfile
import unittest


spec = importlib.util.spec_from_file_location('deploy_hospital_agent',
        Path(__file__).resolve().parents[1] / 'tools/deploy_hospital_agent.py')
deploy = importlib.util.module_from_spec(spec)
spec.loader.exec_module(deploy)


class ScenarioDeploymentTests(unittest.TestCase):
    def test_scenario_handlers_preserved_and_namespace_qualified_in_deployed_copy(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            original = b'from scenario_actor import ScenarioActor\n# /scenario\nOBX|1|NM|{observation}||'
            (root / 'agent.py').write_bytes(original)
            for name in ('config.py', 'scenario_actor.py', 'scenario_profile.py'):
                (root / name).write_bytes(name.encode())
            sources = deploy.actor_sources(root, 'scenarios-v1')
            self.assertIn(b'# /scenario', sources['agent.py'])
            self.assertIn(b'{observation}^Measurement^99HIOT||', sources['agent.py'])
            self.assertEqual((root / 'agent.py').read_bytes(), original)
            self.assertEqual(sources['scenario_actor.py'], b'scenario_actor.py')
            self.assertEqual(sources['scenario_profile.py'], b'scenario_profile.py')

    def test_general_actor_cannot_replace_scenario_actor(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / 'agent.py').write_bytes(b'# normal hospital actor')
            (root / 'config.py').write_bytes(b'')
            with self.assertRaisesRegex(ValueError, 'Scenario projects require'):
                deploy.actor_sources(root, 'scenarios-v1')
