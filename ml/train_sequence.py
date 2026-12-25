"""End-to-end sequence training entry point: preprocesses raw CSV and trains KavachLSTM."""

from ml.preprocess import main as run_preprocess
from ml.train_lstm import main as run_train


def main() -> None:
    run_preprocess()
    run_train()


if __name__ == "__main__":
    main()
