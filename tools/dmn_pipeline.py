"""S-Grade composable DMN pipeline evaluator (chains native v2 5-tables & v1 tables with NEED_MORE_INFO pause/resume)."""

import json

from dify_plugin import Tool

from dmn_client.deployment import configured
from dmn_client.dmn_core_tools import invoke_pipeline


class DmnPipelineTool(Tool):
    @configured
    def _invoke(self, tool_parameters):
        result = invoke_pipeline(self.session.storage, tool_parameters)
        yield self.create_json_message(result)
        yield self.create_variable_message("results", result)
        yield self.create_variable_message("status", str(result.get("status", "FAILED")))
        yield self.create_variable_message("result_json", json.dumps(result, ensure_ascii=False))
        cp = result.get("checkpoint_state")
        yield self.create_variable_message(
            "checkpoint_state_json", json.dumps(cp, ensure_ascii=False) if cp is not None else ""
        )
