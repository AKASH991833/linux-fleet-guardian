"""Keep the original one-shot collector entry point."""
from fleetguard.collector import collect, main

__all__ = ["collect", "main"]

if __name__ == "__main__":
    main()
