# Use OpenJDK 17 slim image
FROM openjdk:17-slim

# Set the working directory inside the container
WORKDIR /app

# Copy the Maven project file first, and install dependencies in layers to cache dependencies
COPY pom.xml .

# Install Maven dependencies (Maven tool)
RUN apt-get update && apt-get install -y maven

# Download all dependencies offline to avoid future downloads
RUN mvn dependency:go-offline -B

# Copy the rest of the application code
COPY . .

# Expose the port your Spring Boot application will use
EXPOSE 8080

# Command to run the Spring Boot application using Maven
CMD ["mvn", "spring-boot:run"]
