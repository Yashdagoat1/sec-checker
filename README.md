# SecChecker — Code, SQLi & C/C++ Guard

Lightweight DevSecOps web app and CI/CD pipeline that checks:
1. **SQL Injection (SQLi):** Raw SQL queries (`sqlparse` + SQLi patterns) and embedded SQL in Python/C/C++ code.
2. **Code Vulnerabilities:** Static analysis via **Flawfinder** + **Cppcheck** (C/C++) and **Bandit** (Python).
3. **C/C++ Syntax & Runtime:** Compiler syntax/warning checks (`gcc`/`g++ -fsyntax-only`) and bounded execution with **AddressSanitizer + UndefinedBehaviorSanitizer** (`-fsanitize=address,undefined`).

---

## Run Locally (Docker)

```bash
docker compose up --build
```
Open `http://localhost:8000`.

## Run Locally (Python)

> Note: Full C/C++ syntax, `cppcheck`, and ASan/UBSan runtime checks require `gcc`, `g++`, and `cppcheck` installed (included automatically in the Docker image).

```bash
pip install -r requirements.txt
pytest -v
uvicorn app.main:app --reload
```

---

## AWS Free Tier Deployment (EC2 `t2.micro` / `t3.micro`)

1. Launch an **Ubuntu** `t2.micro` or `t3.micro` EC2 instance.
2. Configure the **Security Group**:
   * Allow inbound TCP **80** (app) from `0.0.0.0/0`
   * Allow inbound TCP **22** (SSH) from your IP (or GitHub Actions)
3. SSH into EC2, install Docker, and add a **2 GB swap file** (prevents out-of-memory spikes during `g++` ASan compilation on 1 GB RAM):
   ```bash
   sudo fallocate -l 2G /swapfile && sudo chmod 600 /swapfile
   sudo mkswap /swapfile && sudo swapon /swapfile
   echo '/swapfile none swap sw 0 0' | sudo tee -a /etc/fstab

   curl -fsSL https://get.docker.com | sudo sh
   sudo usermod -aG docker ubuntu
   ```
4. Add GitHub Repository Secrets for automatic CI/CD deployment:
   * `DOCKERHUB_USERNAME`
   * `DOCKERHUB_TOKEN`
   * `EC2_HOST` (your EC2 public IP)
   * `EC2_USER` (`ubuntu`)
   * `EC2_SSH_KEY` (your `.pem` private key)
5. Push to `main` — GitHub Actions will run tests, Bandit SAST, Trivy image scan, push the image, and deploy to EC2 on port `80`.
