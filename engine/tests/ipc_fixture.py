"""Spawned child for local synthetic IPC and resource acceptance tests."""

def _fault_fixture(_request, _limits, channel, mode, progress):
    """Finite trusted-child faults for the transport test only."""
    import struct
    import time

    with channel:
        if mode == "short_header":
            channel.sendall(struct.pack("!I", 8)[:2])
        elif mode == "short_body":
            channel.sendall(struct.pack("!I", 8))
            channel.sendall(b"OK")
        elif mode == "oversize":
            channel.sendall(struct.pack("!I", 65536))
            return
        elif mode == "eof":
            return
        elif mode == "exception":
            raise SystemExit(2)
        elif mode == "normal":
            from lineage_agent import worker

            worker._worker_main(_request, _limits, channel)
            return
        elif mode == "memory":
            from lineage_agent import worker

            def allocate(*args, **kwargs):
                bytearray(512 * 1024 * 1024)
                raise AssertionError("allocation ceiling did not apply")

            worker.parse_column_lineage = allocate
            worker._worker_main(_request, _limits, channel)
            return
        progress.value = 1
        time.sleep(4)
