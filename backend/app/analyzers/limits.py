"""Resource limits for trusted analyzer entry points on the Linux worker."""

import os
import resource
import sys

from app.analyzers.runner import OUTPUT_CAP

if __name__ == "__main__":
    cpu_seconds = int(sys.argv[1])
    resource.setrlimit(resource.RLIMIT_CORE, (0, 0))
    resource.setrlimit(resource.RLIMIT_CPU, (cpu_seconds, cpu_seconds + 1))
    resource.setrlimit(resource.RLIMIT_FSIZE, (OUTPUT_CAP, OUTPUT_CAP))
    resource.setrlimit(resource.RLIMIT_AS, (3 * 1024**3, 3 * 1024**3))
    resource.setrlimit(resource.RLIMIT_NOFILE, (128, 128))
    os.execv(sys.argv[2], sys.argv[2:])
