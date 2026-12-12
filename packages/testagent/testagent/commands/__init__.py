"""CLI subcommand registration modules."""

from testagent.commands.arch_and_ui import register_arch_and_ui_commands
from testagent.commands.execution import register_execution_commands
from testagent.commands.ops import register_ops_commands
from testagent.commands.setup_and_matrix import register_setup_and_matrix_commands

__all__ = [
    "register_arch_and_ui_commands",
    "register_execution_commands",
    "register_ops_commands",
    "register_setup_and_matrix_commands",
]
