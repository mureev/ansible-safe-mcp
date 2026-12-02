"""Inspect the tasks in Ansible's local listing mode before alternate approval."""
import os

from ansible import context
from ansible.cli import playbook
from ansible.executor.playbook_executor import PlaybookExecutor


def tagged_t2(task):
    return any(str(tag).strip().casefold() == 't2' for tag in task.tags)


class InspectTasks(PlaybookExecutor):
    def run(self):
        if self._tqm is not None or not context.CLIARGS['listtags']:
            raise SystemExit(1)
        entries = super().run()
        if not entries or not any(entry['plays'] for entry in entries):
            raise SystemExit(1)
        for entry in entries:
            for play in entry['plays']:
                self._loader.set_basedir(play._included_path or os.path.dirname(os.path.realpath(entry['playbook'])))
                variables = self._variable_manager.get_vars(play=play)
                for block in play.compile():
                    # The CLI's output omits rescue and always. get_tasks includes both.
                    if any(tagged_t2(task) for task in block.filter_tagged_tasks(variables).get_tasks()):
                        raise SystemExit(1)
                for block in play.compile_roles_handlers() + play.handlers:
                    for handler in block.get_tasks():
                        # A notified handler runs regardless of the task tag filter.
                        handler.evaluate_tags(set(), set(), all_vars=variables)
                        if tagged_t2(handler):
                            raise SystemExit(1)
        raise SystemExit(0)


if __name__ == '__main__':
    playbook.PlaybookExecutor = InspectTasks
    playbook.main()
