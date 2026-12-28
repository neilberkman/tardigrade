"""Read the OTP advancement harness's completion result."""


def collect_state(bus=None, monitor=None, context=None):
    return {"result": int(bus.ReadDoubleWord(0x20010000))}
