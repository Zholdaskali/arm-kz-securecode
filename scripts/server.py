"""Server deployment entrypoint."""
from _entrypoint import forward

forward('securecode.delivery.server', globals())
