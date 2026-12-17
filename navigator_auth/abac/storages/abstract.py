from abc import ABCMeta, abstractmethod


class AbstractStorage(metaclass=ABCMeta):
    """AbstractStorage.

    Base class for Any Policy Storage.

    Raises:
        RuntimeError: Some exception raised.
        web.InternalServerError: Database connector is not installed.

    Returns:
        A collection of Policies loaded from Storage.
    """

    @abstractmethod
    async def load_policies(self):
        """load_policies.

        Load all Policies from Storage.

        Raise when the source cannot be read: do not return cached rows or an
        empty list instead. PDP.reload_policies() then keeps the published
        policies, records the error in PDP.reload_status, and
        POST /api/v1/abac/reload answers 503 "stale". An implementation that
        hides the error makes that reload look successful, and an empty list
        removes the policies in force. Return an empty list only when the
        source was read and holds no policies.
        """
