Server emulator
===============

The in-memory server is intended for automated tests and protocol development.
It is not a PLC simulator and does not execute a controller program.

Basic example
-------------

.. code-block:: python

   import struct

   from s7commplus import Client, Server

   server = Server()
   server.register_db(
       1,
       {
           "temperature": ("Real", 0),
           "running": ("Bool", 4),
       },
       size=32,
   )
   db = server.get_db(1)
   assert db is not None
   struct.pack_into(">f", db.data, 0, 23.5)

   server.start(host="127.0.0.1", port=11020)
   try:
       with Client() as client:
           client.connect("127.0.0.1", port=11020)
           assert struct.unpack(">f", client.db_read(1, 0, 4))[0] == 23.5
   finally:
       server.stop()

Use an unprivileged, test-specific port and always stop the server in cleanup.
The test suite contains examples covering TLS, protocol versions, session
authentication, subscriptions, and concurrent clients.

Classic S7 on the same port
---------------------------

A real S7-1200/1500 answers classic S7 (PUT/GET) and S7CommPlus on the same
port, 102. The emulator can do the same: pass ``classic_handler`` and every
connection whose COTP Connection Request asks for a two-byte (rack/slot) called
TSAP goes to that handler instead. S7CommPlus clients ask for
``SIMATIC-ROOT-HMI``, ``-ES`` or ``-PG`` and are served as before.

The handler gets the client socket before anything has been read from it, so
another server sees the connection from its first byte.
``s7commplus.server.forward_to`` relays such connections to a server on another
port, for example python-snap7's classic S7 server:

.. code-block:: python

   import ctypes

   import snap7
   from snap7.type import SrvArea

   from s7commplus import Server
   from s7commplus.server import forward_to

   classic = snap7.server.Server()
   db1 = (ctypes.c_uint8 * 16)()
   classic.register_area(SrvArea.DB, 1, db1)
   classic.start(tcp_port=11102)

   server = Server(classic_handler=forward_to("127.0.0.1", 11102))
   server.register_raw_db(1, bytearray(16))
   server.start(host="127.0.0.1", port=11020)

   # snap7.client.Client().connect("127.0.0.1", 0, 1, 11020) now reaches the
   # classic server, and s7commplus.Client().connect("127.0.0.1", port=11020)
   # this emulator.

The two servers keep separate memory: a classic write to DB1 does not change
the S7CommPlus emulator's DB1. Without ``classic_handler`` the emulator serves
every connection as S7CommPlus.

Addresses the emulator serves
-----------------------------

The emulator holds each data block as bytes, so it serves one kind of address: a
ClassicBlob byte range. That is what ``db_read`` and ``db_write`` send, and what
``read_symbolic`` and ``write_symbolic`` send for the LIDs
``[Ids.LID_OMS_STB_CLASSIC_BLOB, offset, size]``.

Everything else is answered with an item error, never with a value:

- an LID path that is not such a range,
- a data block that is not registered,
- a range that is not wholly inside the block,
- a write whose value is not the size its address names.

``DataBlock.read`` and ``DataBlock.write`` raise ``IndexError`` for a range outside
the block. A read is never padded, and a refused write changes nothing.

Block properties
----------------

An EXPLORE of a registered data block's RID returns the block with the attributes
``block_properties`` reads, only those the request asks for. Set them on the
``DataBlock``: ``name`` (``"DB<number>"`` by default, also used in the program
listing), ``load_memory`` (``None``: the data size plus 4096), the times
``code_modified_ns``, ``interface_modified_ns``, ``data_modified_ns`` and
``last_loaded_ns`` (nanoseconds since 1970 UTC), ``titles`` and ``comments`` (texts
by Windows LCID, e.g. ``{1033: "Recipe data"}``) and ``ident_es`` (the IdentES
document, or ``None`` to leave it out). The work memory is the data size.

.. code-block:: python

   db = server.register_raw_db(3, bytearray(64))
   db.name = "Recipe"
   db.titles = {1033: "Recipe data", 1031: "Rezeptdaten"}

TLS emulator
------------

Pass ``use_tls=True`` plus a PEM certificate and key to ``Server.start``. A
client connecting to that server must enable TLS and trust the test CA. Keep
test keys separate from credentials used by real controllers.
