"""S-Grade batch DMN evaluator over KVBundleStore + immutable LRU cache (<= 512 items)."""

import json

from dify_plugin import Tool

from dmn_client.deployment import configured
from dmn_client.dmn_core_tools import invoke_evaluate_batch


class DmnEvaluateBatchTool(Tool):
    @configured
    def _invoke(self, tool_parameters):
        result = invoke_evaluate_batch(self.session.storage, tool_parameters)
        items = result.get("results") if isinstance(result.get("results"), list) else []
        yield self.create_json_message(result)
        yield self.create_variable_message("results", result)
        yield self.create_variable_message("status", str(result.get("status", "FAILED")))
        yield self.create_variable_message("result_json", json.dumps(result, ensure_ascii=False))
        yield self.create_variable_message(
            "item_result_jsons", [json.dumps(x, ensure_ascii=False) for x in items]
        )
