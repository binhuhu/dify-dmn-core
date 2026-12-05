"""S-Grade single-table DMN evaluator over KVBundleStore + LRU cache (100% native DMN structures)."""

import json

from dify_plugin import Tool

from dmn_client.deployment import configured
from dmn_client.dmn_core_tools import invoke_evaluate


class DmnEvaluateTool(Tool):
    @configured
    def _invoke(self, tool_parameters):
        result = invoke_evaluate(self.session.storage, tool_parameters)
        yield self.create_json_message(result)
        yield self.create_variable_message("results", result)
        yield self.create_variable_message("status", str(result.get("status", "FAILED")))
        yield self.create_variable_message("result_json", json.dumps(result, ensure_ascii=False))
