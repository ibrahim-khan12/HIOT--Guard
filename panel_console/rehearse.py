"""Owned clinical-only rehearsal with the original controller and passive observers."""
from runtime_six_classification import main, OUT

if __name__=="__main__":
    try:
        main(panel=True)
    except Exception as error:
        OUT.mkdir(parents=True, exist_ok=True)
        (OUT / "failure.txt").write_text(repr(error))
        raise
