#ifndef LLMFS_LLAMA_ENGINE_H
#define LLMFS_LLAMA_ENGINE_H

#ifdef __cplusplus
extern "C" {
#endif

typedef struct LlmEngine LlmEngine;

typedef struct LlmMessage {
    const char *role;
    const char *content;
    const char *name;
    const char *tool_call_id;
    const char *tool_calls_json;
} LlmMessage;

typedef struct LlmGenParams {
    float temp;
    float top_p;
    int max_tokens;          /* <= 0 means automatic cap up to remaining context */
    int seed;                /* < 0 means random/default */
    int enable_thinking;     /* 1 = enable thinking, 0 = disable */
    int transform;           /* 1 = middle-out drop middle messages if over ctx */
    const char *tool_choice; /* "", "auto", "none", "required", or fn name */
} LlmGenParams;

typedef struct LlmGenResult {
    char *content;           /* malloc'd string */
    char *tool_calls_json;   /* malloc'd JSON array string, or "" */
    char *finish_reason;     /* malloc'd: "stop", "tool_calls", "length", "error" */
    char *error;             /* malloc'd error string, or NULL on success */
    int prompt_tokens;
    int completion_tokens;
} LlmGenResult;

LlmEngine  *llm_engine_init(const char *model_path,
                            const char *model_name_override,
                            const char *chat_template_override,
                            int n_ctx,
                            int n_threads,
                            int enable_thinking_default);
void        llm_engine_free(LlmEngine *eng);
const char *llm_engine_info(LlmEngine *eng);
const char *llm_engine_model_name(LlmEngine *eng);
int         llm_engine_ctx_size(LlmEngine *eng);
int         llm_engine_default_thinking(LlmEngine *eng);

void llm_engine_generate_raw(LlmEngine *eng,
                             const char *prompt,
                             const LlmGenParams *params,
                             LlmGenResult *out);

void llm_engine_generate_chat(LlmEngine *eng,
                              const char *system_prompt,
                              const char *tools_md,
                              const LlmMessage *msgs,
                              int n_msgs,
                              const LlmGenParams *params,
                              LlmGenResult *out);

void llm_gen_result_free(LlmGenResult *res);

#ifdef __cplusplus
}
#endif

#endif /* LLMFS_LLAMA_ENGINE_H */
