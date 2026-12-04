"""退出码和错误类型。message 只能是这里或调用处写死的文字，不能拼接外部命令的输出。"""

OK = 0
USAGE = 2
PRECONDITION = 3
NO_RESOURCE = 4
BUSY = 5
STEP_FAILED = 6
NOT_FOUND = 7


class CtlError(Exception):
    def __init__(self, code, step, message):
        super().__init__(message)
        self.code = code
        self.step = step
        self.message = message


class UsageError(CtlError):
    def __init__(self, message="参数不合法"):
        super().__init__(USAGE, "参数校验", message)
