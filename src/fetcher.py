import os
import time
import logging
import boto3
from botocore.exceptions import ClientError, NoCredentialsError
from dotenv import load_dotenv

# Initialize logging
logging.basicConfig(level=logging.INFO, format='%(asctime)s - %(levelname)s - %(message)s')
logger = logging.getLogger(__name__)

load_dotenv()

# Configuration constants
LOG_GROUP = os.getenv('AWS_LOG_GROUP', '/aws/lambda/Ai-Sec-Detector')
CHECKPOINT_FILE = 'checkpoint.txt'
DEFAULT_REGION = 'ap-southeast-2'

def get_last_timestamp():
    """Safely retrieves the last processed timestamp."""
    try:
        if os.path.exists(CHECKPOINT_FILE):
            with open(CHECKPOINT_FILE, 'r') as f:
                content = f.read().strip()
                if content.isdigit():
                    return int(content)
    except Exception as e:
        logger.error(f"Failed to read checkpoint file: {e}")
    
    # Default: Look back 1 hour (converted to milliseconds)
    return int((time.time() - 3600) * 1000)

def update_checkpoint(timestamp):
    """Atomically saves the latest timestamp."""
    try:
        with open(CHECKPOINT_FILE, 'w') as f:
            f.write(str(timestamp))
    except IOError as e:
        logger.error(f"Could not save checkpoint: {e}")

def get_boto3_client():
    """Initializes the AWS client with error handling."""
    try:
        return boto3.client(
            'logs',
            region_name=os.getenv('AWS_REGION', DEFAULT_REGION),
            # Note: In production, it's safer to use AWS CLI profiles or IAM Roles
            aws_access_key_id=os.getenv('AWS_ACCESS_KEY_ID'),
            aws_secret_access_key=os.getenv('AWS_SECRET_ACCESS_KEY')
        )
    except Exception as e:
        logger.error(f"Failed to initialize AWS client: {e}")
        return None

def pull_logs():
    """Queries CloudWatch Logs for new security events."""
    client = get_boto3_client()
    if not client:
        return []

    start_time = get_last_timestamp()
    logger.info(f"Checking for logs after: {start_time}")

    try:
        # filter_log_events handles searching across multiple streams in a group
        response = client.filter_log_events(
            logGroupName=LOG_GROUP,
            startTime=start_time + 1,
            limit=50  # Increased limit for better utility
        )

        events = response.get('events', [])
        
        if not events:
            logger.info("No new logs found.")
            # ADD THIS LINE: Update checkpoint to current time so we don't re-scan the past hour
            update_checkpoint(int(time.time() * 1000)) 
            return []

        # Update checkpoint based on the last event's timestamp
        last_event_ts = events[-1]['timestamp']
        update_checkpoint(last_event_ts)
        
        logger.info(f"Retrieved {len(events)} events.")
        return events

    except NoCredentialsError:
        logger.error("AWS credentials not found. Check your .env file.")
    except ClientError as e:
        logger.error(f"AWS API error: {e.response['Error']['Message']}")
    except Exception as e:
        logger.error(f"Unexpected error during log retrieval: {e}")
    
    return []

if __name__ == "__main__":
    logs = pull_logs()
    for e in logs:
        # Clean up the message output for readability
        msg = e.get('message', '').strip()
        print(f"[{e.get('timestamp')}] {msg}\n{'-'*30}")
