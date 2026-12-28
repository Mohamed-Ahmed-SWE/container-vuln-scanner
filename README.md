# Container Vulnerability Scanner

A web app that checks container images for known security problems (CVEs). You give it an image name or upload an image file. A worker scans it with [Trivy](https://github.com/aquasecurity/trivy), and a dashboard shows what was found, how serious it is, and which packages have a fix.

University Cloud course project. This is a fork of [Light-Of-Moon/container-vuln-scanner](https://github.com/Light-Of-Moon/container-vuln-scanner).

## Screenshots

| Dashboard | Scan details |
| --- | --- |
| ![Dashboard with finished scans](docs/screenshots/dashboard.png) | ![List of vulnerabilities in one image](docs/screenshots/scan-details.png) |

| Filter by severity | Upload an image |
| --- | --- |
| ![Only critical vulnerabilities](docs/screenshots/filter.png) | ![Upload window](docs/screenshots/upload.png) |

## Demo

https://github.com/user-attachments/assets/e6d32402-da7d-44af-b7eb-852b683a9abf

[Watch the demo video](docs/demo.mp4) (55 seconds, captions, no sound).

## Features

- Scan an image from Docker Hub or another public registry by its name.
- Upload an image saved with `docker save` (`.tar`, `.tar.gz` or `.tgz`, up to 2 GB).
- Upload a Dockerfile to check it for bad settings. The file is checked, not built.
- See the status change while the scan runs: pending, pulling, scanning, parsing, completed or failed.
- See a risk score for each image: critical = 100 points, high = 50, medium = 10, low = 1.
- Search the results, filter by severity or by "has a fix", and export the full report as JSON.
- Scan an image again or delete a scan.

## How it works

```mermaid
graph LR
    User[Browser] --> Front[Frontend: React + Nginx]
    User --> API[API: FastAPI]
    API --> DB[(PostgreSQL)]
    Worker[Worker] -->|takes pending scans| DB
    Worker --> Trivy[Trivy]
    API -->|uploaded files| Trivy
    Trivy --> Registry[Image registry]
```

The API saves each request in the database as a pending scan. The worker checks the database every 5 seconds, takes the next pending scan, runs Trivy and saves the result. There is no separate queue service. Uploaded files are scanned by the API container.

## Technologies

| Part | Used |
| --- | --- |
| API and worker | Python 3.11, FastAPI, SQLAlchemy (async) |
| Database | PostgreSQL 15 |
| Scanner | Trivy |
| Frontend | React 18, Vite, Tailwind CSS, Nginx |
| Running it | Docker Compose, Kubernetes, ArgoCD |
| Tests | Pytest |

## Run it

You need Docker with Docker Compose. Ports 5173, 8000 and 5432 must be free.

1. Download the project:

   ```bash
   git clone https://github.com/Mohamed-Ahmed-SWE/container-vuln-scanner.git
   cd "container-vuln-scanner/cloud - vuln"
   ```

2. Copy the settings file, then open `.env` and change `POSTGRES_PASSWORD`:

   ```bash
   cp .env.example .env
   ```

3. Start everything. The first build downloads Trivy and its vulnerability database, so it can take several minutes:

   ```bash
   docker compose up -d --build
   ```

4. Open the dashboard at <http://localhost:5173>. Type `alpine:3.10` and press the search button.

The API documentation is at <http://localhost:8000/docs>.

Stop the app with `docker compose down`. Add `-v` to delete the saved scans too.

## Tests

Run these in the `cloud - vuln` folder. They need no database and no Trivy:

```bash
docker run --rm -v "$PWD:/app" -w /app python:3.11-slim sh -c "pip install -q -r requirements-dev.txt && pytest"
```

## API

| Request | What it does |
| --- | --- |
| `POST /api/v1/scan` | Ask for a scan of an image |
| `POST /api/v1/scan/upload` | Upload an image file or a Dockerfile |
| `GET /api/v1/scans` | List scans (pages, filter by `status` and `image_name`) |
| `GET /api/v1/scans/{id}` | One scan with the full report |
| `DELETE /api/v1/scans/{id}` | Delete a scan |
| `GET /api/v1/dashboard/stats` | Numbers for the dashboard |
| `GET /health` | Shows that the API is running |

## Kubernetes and ArgoCD

The files are in [`cloud - vuln/k8s`](cloud%20-%20vuln/k8s/README.md), and the steps are in [QUICK_START.md](cloud%20-%20vuln/QUICK_START.md) and [ARGOCD_SETUP.md](cloud%20-%20vuln/ARGOCD_SETUP.md). Change the example passwords in the files first.

## AWS deployment (EKS)

We ran the project on AWS during the course. That service is closed now, but you can run it on your own AWS account. You need the AWS CLI, `eksctl` and `kubectl`. AWS charges for the cluster while it runs.

Do these steps in the `cloud - vuln` folder:

1. Create a place for the images in ECR, then build the images and push them to it. Do the same for the frontend.
   ```bash
   aws ecr create-repository --repository-name vulnscan-backend
   ```
2. Create the EKS cluster:
   ```bash
   eksctl create cluster --name vulnscan-prod --node-type t3.medium --nodes 2
   ```
3. In the `k8s/*.yaml` files, change the images to your ECR addresses. Then apply the files in the order written in the [Kubernetes guide](cloud%20-%20vuln/k8s/README.md).

## Limits

- There is no login. Anybody who can open the app can see, add and delete scans, so Docker Compose opens it on your own computer only. Do not put it on the internet as it is.
- Images from private registries are not supported: there is no place to enter registry credentials.
- If the API stops while it scans an uploaded file, that scan stays in the "scanning" state.

## Team

- Mohamed Ahmed
- Mohamed Salah
- Mohamed Tarek
- Ahmed Mohamed El-Asmar

## What I fixed in this fork

- **First start:** a new database now gets all its tables, so scans are saved and finished. The table types were not created before.
- **Input checks:** a wrong image name, file name or scan id now gets a clear message. A name can no longer pass options to Trivy or write outside the upload folder.
- **Several workers:** each scan now runs once. Workers lock a scan before they start it.
- **Dockerfile check:** the problems Trivy finds are now counted in the score. A file with problems was shown as clean.
- **Dashboard:** it now asks for updates every few seconds, not all the time. The most serious problems come first, and it fits a phone screen.
- **Packages and tests:** I updated packages with known vulnerabilities, and the 55 tests pass.

## Licence

No licence has been chosen yet.

Scan only images that you are allowed to scan.
