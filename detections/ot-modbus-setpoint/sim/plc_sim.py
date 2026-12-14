"""Booster pump station PLC simulator, pymodbus 3.16 SimDevice API."""
import asyncio, random, sys
from pymodbus.simulator import SimData, SimDevice, DataType
from pymodbus.server import ModbusTcpServer

UNIT = 1
# One shared register block. 0-2 = operator setpoints (written by the HMI), 10-14 = process values.
REGS = [1500, 60, 1, 0, 0, 0, 0, 0, 0, 0, 250, 1500, 405, 300, 60, 0]

async def physics(server):
    level, rpm, valve = 250.0, 1500.0, 60.0
    while True:
        sp_rpm, sp_valve, _ = await server.async_getValues(UNIT, 3, 0, 3)
        rpm += (sp_rpm - rpm) * 0.2 + random.gauss(0, 3)
        valve += (sp_valve - valve) * 0.3
        flow = rpm / 1500 * 300 * valve / 60 + random.gauss(0, 2)
        press = 0.00018 * rpm ** 2 + random.gauss(0, 2)
        level = min(max(level + (flow - 300) * 0.01 + random.gauss(0, 0.3), 0), 500)
        await server.async_setValues(UNIT, 16, 10, [int(level), int(rpm), int(press), int(max(flow, 0)), int(valve)])
        await asyncio.sleep(1)

async def main(port):
    dev = SimDevice(id=UNIT, simdata=[SimData(0, values=REGS, datatype=DataType.REGISTERS)])
    server = ModbusTcpServer(dev, address=("0.0.0.0", port))
    asyncio.create_task(physics(server))
    await server.serve_forever()

if __name__ == "__main__":
    asyncio.run(main(int(sys.argv[1]) if len(sys.argv) > 1 else 502))
