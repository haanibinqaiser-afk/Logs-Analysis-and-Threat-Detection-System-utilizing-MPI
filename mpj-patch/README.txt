Fault-tolerance patches for MPJ Express 0.44
============================================

Two files of MPJ Express are changed (every change is marked "LTDE patch"). build.bat compiles them and puts them
into LTDE.jar (folder mpjpatch/); at run time MpiSetup.installNiodevPatch copies them into the LTDE folder.
Both the MPJ daemon and every LTDE process have that folder FIRST on their class path, so these classes are used
instead of the ones inside mpj.jar / daemon.jar. MPJ Express itself is not modified.

1. src/xdev/niodev/NIODevice.java  (the network device, niodev)
   Before: when ANY connection was closed or reset (one computer crashed, was switched off or lost its network),
   the selector thread of every other process shut the whole device down, or died silently. One lost computer
   therefore stopped the communication of the entire cluster.
   Now: unless the process is finishing (MPI.Finalize), only the broken connection is dropped; messages from and to
   all other processes keep flowing. Sends to the lost process fail with an exception, which LTDE's Cluster handles
   (the computer is shown as Offline).

2. src/runtime/daemon/ConnectionManager.java  (the daemon's job clean-up)
   Before: a connection to the daemon that never sent a job (for example a "is the daemon running?" check) made
   killProcesses() throw a NullPointerException, which ended the clean-up thread. From then on, processes of a job
   whose starter had gone were never stopped and stayed running.
   Now: such connections are skipped. (LTDE also no longer connects to the internal daemon port to check it.)

Source: MPJ Express 0.44 (MIT licence, see mpj/LICENSE.txt in the package).
