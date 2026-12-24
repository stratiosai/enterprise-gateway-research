"""Expose the runtime MCP contract checks to repository scripts."""

from pathlib import Path
import sys

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from services.shared.tool_contract import complete_tool_list, reviewed_schemas, schema_digest, verify_tool_list

__all__ = ["complete_tool_list", "reviewed_schemas", "schema_digest", "verify_tool_list"]
