FROM public.ecr.aws/lambda/python:3.12

# Install runtime dependencies into the Lambda task root
COPY requirements.txt ${LAMBDA_TASK_ROOT}/
RUN pip install --no-cache-dir -r ${LAMBDA_TASK_ROOT}/requirements.txt

# Copy microservice source and offline fixtures
COPY core/ ${LAMBDA_TASK_ROOT}/core/
COPY portals/ ${LAMBDA_TASK_ROOT}/portals/
COPY fixtures/ ${LAMBDA_TASK_ROOT}/fixtures/
COPY handler.py ${LAMBDA_TASK_ROOT}/handler.py

# Ensure sample_order.pdf fixture is present if container runs in sandbox mode
RUN python ${LAMBDA_TASK_ROOT}/fixtures/generate_fixtures.py

CMD ["handler.lambda_handler"]
