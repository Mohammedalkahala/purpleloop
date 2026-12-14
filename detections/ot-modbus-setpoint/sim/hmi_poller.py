"""HMI / SCADA poller: reads the PLC every second, changes setpoints on a normal schedule."""
import asyncio, random, sys, time
from pymodbus.client import AsyncModbusTcpClient

PLC, PORT = sys.argv[1], int(sys.argv[2]) if len(sys.argv) > 2 else 502
SCHEDULE_S = float(sys.argv[3]) if len(sys.argv) > 3 else 1200  # operator changes setpoints every ~20 min

async def main():
    c = AsyncModbusTcpClient(PLC, port=PORT)
    await c.connect()
    next_change = time.time() + SCHEDULE_S
    while True:
        await c.read_holding_registers(0, count=15, device_id=1)   # FC3, one poll covers setpoints + process values
        if time.time() >= next_change:                             # normal operator moves, inside the plant's normal band
            await c.write_register(0, random.randint(1450, 1550), device_id=1)
            await c.write_register(1, random.randint(55, 65), device_id=1)
            next_change = time.time() + SCHEDULE_S * random.uniform(0.7, 1.3)
        await asyncio.sleep(1)

asyncio.run(main())
